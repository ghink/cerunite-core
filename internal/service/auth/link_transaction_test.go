package auth

import (
	"errors"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"github.com/lib/pq"
)

// loadSessionTestConfig 加载用于测试的浏览器会话的应用程序默认设置
func loadSessionTestConfig(t *testing.T) {
	t.Helper()
	t.Setenv("CERUNITE_SECURITY_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	t.Setenv("CERUNITE_SECURITY_SIGNING_KEY_FILE", "session-test-signing.pem")
	t.Setenv("CERUNITE_URLS_API", "https://api.example.test")
	t.Setenv("CERUNITE_URLS_ACCOUNT", "https://account.example.test")
	t.Setenv("CERUNITE_SECURITY_RP_ID", "example.test")
	if err := config.Load("../../../config.example.yaml", nil); err != nil {
		t.Fatal(err)
	}
}

// TestInvitationCommitsWithSession 在策略和会话存储出现失败后，重试未成功的邀请
func TestInvitationCommitsWithSession(t *testing.T) {
	engine := testutil.PostgreSQL(t)
	loadSessionTestConfig(t)
	ctx := policy.WithRequestSnapshot(database.WithEngine(t.Context(), engine))
	raw := security.Token()
	now := time.Now().UTC()
	link := OneTimeLink{Hash: security.Digest(raw), Email: "invited@example.test", Purpose: "invite", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	if _, err := engine.Insert(&link); err != nil {
		t.Fatal(err)
	}
	user, err := linkUser(ctx, &link)
	if err != nil {
		t.Fatal(err)
	}

	// 在初始请求获取策略快照后更改域准入
	const settings = "INSERT INTO instance_settings(key,value) VALUES('identity',?::jsonb) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value"
	if _, err := engine.Exec(settings, `{"blocked_email_domains":["example.test"]}`); err != nil {
		t.Fatal(err)
	}
	var accepted policy.PasswordWrite
	if err := policy.WithPassword(ctx, "FixturePassphrase29!", user, nil, func(candidate policy.PasswordWrite) error {
		accepted = candidate
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := authenticateLink(ctx, &link, user, accepted, BrowserAuthentication{}); !errors.Is(err, apperrors.ErrEmailDomainBlocked) {
		t.Fatal("invitation ignored current contact policy", err)
	}

	// 在账号和链接已更新后，拒绝一次会话写入操作
	if _, err := engine.Exec(settings, `{"registration":false}`); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Exec("ALTER TABLE sessions ADD CONSTRAINT fixture_session_unavailable CHECK (false) NOT VALID"); err != nil {
		t.Fatal(err)
	}
	var constraint *pq.Error
	_, err = authenticateLink(ctx, &link, user, accepted, BrowserAuthentication{})
	if !errors.As(err, &constraint) || constraint.Constraint != "fixture_session_unavailable" {
		t.Fatal("expected the session storage constraint to reject issuance", err)
	}
	if _, err := lookupLink(ctx, raw, ""); err != nil {
		t.Fatal("failed session spent the invitation", err)
	}

	if _, err := engine.Exec("ALTER TABLE sessions DROP CONSTRAINT fixture_session_unavailable"); err != nil {
		t.Fatal(err)
	}
	result, err := authenticateLink(ctx, &link, user, accepted, BrowserAuthentication{})
	if err != nil || result.Session == nil {
		t.Fatal("invitation did not create the account and session on retry", err)
	}
	if _, err := lookupLink(ctx, raw, ""); !errors.Is(err, apperrors.ErrAuthenticationVerification) {
		t.Fatal("successful invitation remained available", err)
	}
}

// TestEmailLinkWaitsForSecondFactorStorage 在质询存储恢复后，重试登录链接
func TestEmailLinkWaitsForSecondFactorStorage(t *testing.T) {
	newCodeRedisFixture(t)
	engine := testutil.PostgreSQL(t)
	ctx := database.WithEngine(t.Context(), engine)
	raw, email := security.Token(), "member@example.test"
	user := &model.User{ID: security.UUID(), UID: security.UID(), Email: &email, TOTPSecret: "enrolled"}
	if _, err := engine.Insert(user); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	link := OneTimeLink{Hash: security.Digest(raw), Email: email, Purpose: "login", UserID: &user.ID,
		Stamp: AuthStamp(user), CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	if _, err := engine.Insert(&link); err != nil {
		t.Fatal(err)
	}

	request := BrowserAuthentication{Browser: security.Token()}
	unavailable := cache.WithStore(ctx, cache.Store{})
	failed, readErr := authenticateLink(unavailable, &link, user, policy.PasswordWrite{}, request)
	if !errors.Is(readErr, apperrors.ErrCacheUnavailable) || failed.MFAChallengeID != "" {
		t.Fatal("unavailable store produced an unexpected challenge result", readErr)
	}
	if _, err := lookupLink(ctx, raw, request.Browser); err != nil {
		t.Fatal("unavailable challenge store spent the link", err)
	}

	result, err := authenticateLink(ctx, &link, user, policy.PasswordWrite{}, request)
	var pending MFAChallenge
	if err != nil || result.MFAChallengeID == "" || cache.Get(ctx, "mfa", result.MFAChallengeID, &pending) != nil || pending.UserID != user.ID {
		t.Fatal("retry did not return the stored challenge", err)
	}
}
