package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"xorm.io/xorm"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
)

// unavailableMFAStore 中断下一个浏览器质询的发布
type unavailableMFAStore struct {
	codePolicyHook
	unavailable bool
}

// ProcessHook 通过验证联系凭证的操作，并控制对 MFA 存储的写入行为
func (h *unavailableMFAStore) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, command redis.Cmder) error {
		if h.unavailable && command.Name() == "set" {
			key, _ := command.Args()[1].(string)
			if strings.Contains(key, ":mfa:") {
				return apperrors.ErrCacheUnavailable
			}
		}
		return next(ctx, command)
	}
}

// contactLoginFixture 准备一个真实的联系凭证和一个与同一账号关联的浏览器
func contactLoginFixture(t *testing.T, factor string) (context.Context, *xorm.Engine, string, BrowserAuthentication) {
	t.Helper()
	engine := testutil.PostgreSQL(t)
	loadSessionTestConfig(t)
	ctx := database.WithEngine(t.Context(), engine)
	id, challenge := putCodeProof(t, "login")
	user := &model.User{ID: security.UUID(), UID: security.UID(), Email: &challenge.Identifier, TOTPSecret: factor}
	if _, err := engine.Insert(user); err != nil {
		t.Fatal(err)
	}
	request := BrowserAuthentication{Browser: security.Token()}
	challenge.UserID, challenge.Stamp, challenge.Browser = user.ID, AuthStamp(user), security.Digest(request.Browser)
	if err := cache.Put(ctx, "code", id, challenge, time.Minute); err != nil {
		t.Fatal(err)
	}
	return ctx, engine, id, request
}

// TestContactLoginRetriesUncommittedSession 在会话存储失败的情况下，仍然能使用凭证
func TestContactLoginRetriesUncommittedSession(t *testing.T) {
	newCodeRedisFixture(t)
	ctx, engine, id, request := contactLoginFixture(t, "")
	if _, err := engine.Exec("ALTER TABLE sessions ADD CONSTRAINT fixture_login_unavailable CHECK (false) NOT VALID"); err != nil {
		t.Fatal(err)
	}
	if result, _, err := AuthenticateContact(ctx, id, "123456", request); err == nil || result.Session != nil {
		t.Fatal("unexpected session", err)
	}

	// 在会话存储恢复后，完成相同的登录操作
	if _, err := engine.Exec("ALTER TABLE sessions DROP CONSTRAINT fixture_login_unavailable"); err != nil {
		t.Fatal(err)
	}
	if result, _, err := AuthenticateContact(ctx, id, "123456", request); err != nil || result.Session == nil {
		t.Fatal("retry lost the proof", err)
	}
	if _, _, err := AuthenticateContact(ctx, id, "123456", request); !errors.Is(err, apperrors.ErrAuthenticationVerification) {
		t.Fatal(err)
	}
}

// TestContactLoginRetriesUnpublishedMFA 保留一段代码，直到其后续步骤能够执行
func TestContactLoginRetriesUnpublishedMFA(t *testing.T) {
	client := newCodeRedisFixture(t)
	ctx, _, id, request := contactLoginFixture(t, "enrolled")
	failure := &unavailableMFAStore{unavailable: true}
	client.AddHook(failure)
	if result, _, err := AuthenticateContact(ctx, id, "123456", request); !errors.Is(err, apperrors.ErrCacheUnavailable) || result.MFAChallengeID != "" {
		t.Fatal("unavailable MFA store produced an unexpected outcome", err)
	}

	failure.unavailable = false
	result, _, err := AuthenticateContact(ctx, id, "123456", request)
	var pending MFAChallenge
	if err != nil || result.MFAChallengeID == "" || cache.Get(ctx, "mfa", result.MFAChallengeID, &pending) != nil {
		t.Fatal("retry did not publish the next factor", err)
	}
	if _, _, err := AuthenticateContact(ctx, id, "123456", request); !errors.Is(err, apperrors.ErrAuthenticationVerification) {
		t.Fatal(err)
	}
}
