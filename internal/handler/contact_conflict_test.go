package handler

import (
	"context"
	"errors"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"go.gh.ink/toolbox/data"
	"go.gh.ink/toolbox/xfmt"
)

// TestContactConflictPreservesProof 仅在验证后返回可操作的冲突信息，并保留精确的重试记录
func TestContactConflictPreservesProof(t *testing.T) {
	base := newBoundaryFixture(t)

	for index, column := range []string{"email", "phone"} {
		for offset, locale := range []string{"en", "zh-CN"} {
			t.Run(data.StrConcat(column, "/", locale), func(t *testing.T) {
				user, browser := auditSignedInUser(t, base.app)
				owner, _ := credentialUser(t, base.app, true)
				identifier := data.StrConcat(security.UID(), "@example.test")

				if column == "phone" {
					identifier = xfmt.Sprintf("+447700900%d", 100+index*2+offset)
				}

				if _, err := database.E.Table(new(model.User)).ID(owner.ID).Update(map[string]any{column: identifier}); err != nil {
					t.Fatal(err)
				}

				proof := auditCode(t, browser, user, identifier, "contact")
				invalid := map[string]any{"challenge_id": proof["challenge_id"], "code": "654321"}
				verificationRequest(t, browser, locale, "/account/contact", invalid, 400)
				before := auditSnapshot(t, user, "account.contact_change")
				id := proof["challenge_id"].(string)
				var expected auth.CodeChallenge

				if err := cache.Get(context.Background(), "code", id, &expected); err != nil {
					t.Fatal(err)
				}

				// 在不更改凭据、会话或错误猜测预算的情况下，重试已验证的冲突
				for range 2 {
					response := verificationRequest(t, browser, locale, "/account/contact", proof, 409)

					if response.Message != i18n.Error(locale, apperrors.ErrContactInUse.Code()) || strings.Contains(response.Message, identifier) {
						t.Fatal("contact conflict lost its localised private explanation")
					}

					assertAuditRollback(t, user, "account.contact_change", before)
					assertContactProofRetained(t, id, expected)
				}

				// 解除冲突的分配，并使用相同的验证过的质询
				replacement := any(nil)

				if column == "email" {
					replacement = data.StrConcat(security.UID(), "@example.test")
				}

				if _, err := database.E.Table(new(model.User)).ID(owner.ID).Update(map[string]any{column: replacement}); err != nil {
					t.Fatal(err)
				}

				verificationRequest(t, browser, locale, "/account/contact", proof, 200)
				assertContactCommitted(t, user, id, column, identifier, before)
			})
		}
	}
}

// assertContactProofRetained 检查缓存的快照和剩余的错误尝试许可
func assertContactProofRetained(t *testing.T, id string, expected auth.CodeChallenge) {
	t.Helper()
	ctx := context.Background()
	var retained auth.CodeChallenge

	if err := cache.Get(ctx, "code", id, &retained); err != nil || retained != expected {
		t.Fatal("conflict consumed or changed the verification proof", err)
	}

	if failures, err := cache.R.Get(ctx, testutil.Must(cache.Key("code-failure", id))).Int(); err != nil || failures != 1 {
		t.Fatal("conflict spent or reset the incorrect-code budget", err)
	}
}

// assertContactCommitted 验证保存的标识符、已使用的凭证以及单个权限的撤销
func assertContactCommitted(t *testing.T, user *model.User, id, column, identifier string, before auditSecuritySnapshot) {
	t.Helper()
	var current model.User

	if found, err := database.E.ID(user.ID).Get(&current); err != nil || !found {
		t.Fatal("changed contact account is missing", err)
	}

	value := current.Email

	if column == "phone" {
		value = current.Phone
	}

	if value == nil || *value != identifier {
		t.Fatal("contact retry did not save the verified identifier")
	}

	var proof auth.CodeChallenge

	if err := cache.Get(context.Background(), "code", id, &proof); !errors.Is(err, apperrors.ErrRecordNotFound) {
		t.Fatal("successful change retained its proof", err)
	}

	state := auditSnapshot(t, user, "account.contact_change")

	if state.sessions != "[]" || state.audits != before.audits+1 {
		t.Fatal("contact change did not revoke sessions and record exactly one success")
	}
}

// TestContactRetryAfterPolicyAndCommitFailure 在地址变更提交之前，保持原有的验证地址不变
func TestContactRetryAfterPolicyAndCommitFailure(t *testing.T) {
	base := newBoundaryFixture(t)
	user, browser := auditSignedInUser(t, base.app)
	identifier := data.StrConcat(security.UID(), "@example.test")
	proof := auditCode(t, browser, user, identifier, "contact")
	before := auditSnapshot(t, user, "account.contact_change")
	const settings = "INSERT INTO instance_settings(key,value) VALUES('identity',?::jsonb) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value"
	if _, err := database.E.Exec(settings, `{"allowed_email_domains":["allowed.test"]}`); err != nil {
		t.Fatal(err)
	}
	response := verificationRequest(t, browser, "en", "/account/contact", proof, 400)
	if response.Message != i18n.Error("en", apperrors.ErrEmailDomainBlocked.Code()) {
		t.Fatal("contact policy rejection was not classified")
	}
	assertAuditRollback(t, user, "account.contact_change", before)

	// 在策略通过且账本失败的情况下，使用原始凭证进行重试
	if _, err := database.E.Exec(settings, `{}`); err != nil {
		t.Fatal(err)
	}
	release := rejectAuditInsert(t, "account.contact_change", true)
	verificationRequest(t, browser, "en", "/account/contact", proof, 500)
	assertAuditRollback(t, user, "account.contact_change", before)
	release()
	verificationRequest(t, browser, "en", "/account/contact", proof, 200)
	assertContactCommitted(t, user, proof["challenge_id"].(string), "email", identifier, before)
}
