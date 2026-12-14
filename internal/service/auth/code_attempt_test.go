package auth

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"go.gh.ink/toolbox/data"
)

// putCodeProof 存储一个独立绑定的联系人代码质询
func putCodeProof(t *testing.T, purpose string) (string, CodeChallenge) {
	t.Helper()
	id := security.Token()
	challenge := CodeChallenge{
		Identifier: "person@example.test",
		Purpose:    purpose,
		Hash:       testutil.Must(security.MAC(data.StrConcat(id, ":123456"))),
		Browser:    security.Digest("browser"),
		Audience:   "account",
	}

	if err := cache.Put(context.Background(), "code", id, challenge, 10*time.Minute); err != nil {
		t.Fatal(err)
	}

	return id, challenge
}

// verifiedCodeProof 按正常流程核验验证码，保留提交时需要比对的缓存快照
func verifiedCodeProof(t *testing.T, purpose string) (string, *CodeChallenge) {
	t.Helper()
	id, _ := putCodeProof(t, purpose)
	verified, err := VerifyCode(t.Context(), id, "123456", purpose, "browser", "account", false)
	if err != nil {
		t.Fatal(err)
	}
	return id, verified
}

// TestContactCodeIgnoresPasswordLocks 使标识符密码保护独立于已验证的联系人所有权
func TestContactCodeIgnoresPasswordLocks(t *testing.T) {
	client := newCodeRedisFixture(t)
	ctx := context.Background()

	for _, purpose := range []string{"login", "reset", "register", "contact", "mini_link"} {
		t.Run(purpose, func(t *testing.T) {
			id, challenge := putCodeProof(t, purpose)
			key := testutil.Must(cache.Key("identifier-lock", challenge.Identifier))

			if err := client.Set(ctx, key, "1", time.Hour).Err(); err != nil {
				t.Fatal(err)
			}

			if proof, err := VerifyCode(ctx, id, "123456", purpose, "browser", "account", true); proof == nil || err != nil {
				t.Fatal("password lock blocked contact verification", err)
			}

			if exists, err := client.Exists(ctx, key).Result(); err != nil || exists != 1 {
				t.Fatal("code verification cleared an unrelated password lock", exists, err)
			}
		})
	}
}

// TestCorrectContactProofDoesNotSpendGuessBudget 允许在统计错误密码时进行密码更正
func TestCorrectContactProofDoesNotSpendGuessBudget(t *testing.T) {
	newCodeRedisFixture(t)
	ctx := context.Background()
	id, _ := putCodeProof(t, "register")

	for range 12 {
		if _, err := VerifyCode(ctx, id, "123456", "register", "browser", "account", false); err != nil {
			t.Fatal("valid proof consumed the correction budget", err)
		}
	}

	for range 4 {
		if _, err := VerifyCode(ctx, id, "654321", "register", "browser", "account", false); !errors.Is(err, apperrors.ErrAuthenticationDenied) {
			t.Fatal("incorrect proof was accepted", err)
		}
	}

	if _, err := VerifyCode(ctx, id, "123456", "register", "browser", "account", false); err != nil {
		t.Fatal("four incorrect proofs prevented a correct retry", err)
	}

	if _, err := VerifyCode(ctx, id, "654321", "register", "browser", "account", false); !errors.Is(err, apperrors.ErrAuthenticationDenied) {
		t.Fatal("fifth incorrect proof was accepted", err)
	}

	if _, err := VerifyCode(ctx, id, "123456", "register", "browser", "account", true); !errors.Is(err, apperrors.ErrAuthenticationDenied) {
		t.Fatal("exhausted proof regained authority", err)
	}
}

// TestContactProofBindingFailuresDoNotConsumeBudget 防止其他浏览器耗尽已知的质询标识符
func TestContactProofBindingFailuresDoNotConsumeBudget(t *testing.T) {
	newCodeRedisFixture(t)
	id, _ := putCodeProof(t, "login")

	for range 12 {
		if _, err := VerifyCode(context.Background(), id, "123456", "login", "other-browser", "account", true); !errors.Is(err, apperrors.ErrAuthenticationDenied) {
			t.Fatal("foreign browser received verification authority", err)
		}
	}

	if _, err := VerifyCode(context.Background(), id, "123456", "login", "browser", "account", true); err != nil {
		t.Fatal("foreign browser exhausted the owner's proof", err)
	}
}

// TestContactCodeConsumptionSerialises 在并发请求中接受一个当前的凭证
func TestContactCodeConsumptionSerialises(t *testing.T) {
	newCodeRedisFixture(t)
	id, _ := putCodeProof(t, "login")
	var workers sync.WaitGroup
	var accepted atomic.Int32
	failures := make(chan error, 24)

	for range 24 {
		workers.Go(func() {
			_, err := VerifyCode(context.Background(), id, "123456", "login", "browser", "account", true)

			if err == nil {
				accepted.Add(1)
			} else if !errors.Is(err, apperrors.ErrAuthenticationDenied) {
				failures <- err
			}
		})
	}

	workers.Wait()
	close(failures)

	for err := range failures {
		t.Fatal(err)
	}

	if accepted.Load() != 1 {
		t.Fatal("contact code consumption was not exclusive", accepted.Load())
	}
}

// TestContactCodeRechecksCachedSnapshot 防止已更改的待处理质询接受之前已验证的凭证
func TestContactCodeRechecksCachedSnapshot(t *testing.T) {
	newCodeRedisFixture(t)
	id, challenge := putCodeProof(t, "login")
	verified := testutil.Must(VerifyCode(context.Background(), id, "123456", "login", "browser", "account", false))
	replacement := challenge
	replacement.UserID = "replacement-account"

	if err := cache.Put(context.Background(), "code", id, replacement, time.Minute); err != nil {
		t.Fatal(err)
	}

	if err := acceptCodeAttempt(context.Background(), id, verified, true, true); !errors.Is(err, apperrors.ErrAuthenticationDenied) {
		t.Fatal("changed challenge accepted stale proof", err)
	}

	var retained CodeChallenge

	if err := cache.Get(context.Background(), "code", id, &retained); err != nil || retained != replacement {
		t.Fatal("stale proof consumed the replacement challenge", err)
	}
}
