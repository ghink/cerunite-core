package auth

import (
	"context"
	"database/sql/driver"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/redis/go-redis/v9"
	"go.gh.ink/cask"
	"go.gh.ink/json"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/lib/pq"
)

// TestPasskeyChallengeStorePreservesCause 验证缓存资源是否仍然可用于诊断
func TestPasskeyChallengeStorePreservesCause(t *testing.T) {
	oldR, oldC := cache.R, cache.C
	cache.R, cache.C = nil, nil
	t.Cleanup(func() { cache.R, cache.C = oldR, oldC })

	if _, err := takePasskey(t.Context(), "challenge", "login", BrowserAuthentication{}); !errors.Is(err, apperrors.ErrCacheUnavailable) {
		t.Fatal("cache cause lost", err)
	}
}

// TestPasskeyStorageFailuresPreserveCauses 验证账号查找和计数器写入是否保留有类型化的失败记录
func TestPasskeyStorageFailuresPreserveCauses(t *testing.T) {
	old := database.E
	t.Cleanup(func() { database.E = old })
	cause := &pq.Error{Code: "08006", Message: "private database diagnostics"}
	database.E = testutil.SQLEngine(t, testutil.SQLFixture{
		Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) { return nil, cause },
		Exec:  func(context.Context, string, []driver.NamedValue) (driver.Result, error) { return nil, cause },
	})
	_, err := loadPasskeyUser(context.Background(), []byte("credential"), []byte(security.UID()))
	assertPasskeyStorageCause(t, err, cause)
	wrapped := protocol.ErrBadRequest.WithError(err)
	assertPasskeyStorageCause(t, passkeyFailure(wrapped), cause)
	actor := &WebUser{User: &model.User{ID: "user"}, Rows: map[string]string{}}
	_, err = recordPasskeyProof(context.Background(), actor, &webauthn.Credential{ID: []byte("credential")})
	assertPasskeyStorageCause(t, err, cause)
	invalid := protocol.ErrBadRequest.WithDetails("invalid assertion")

	if err = passkeyFailure(invalid); !errors.Is(err, apperrors.ErrAuthenticationDenied) || !errors.Is(err, invalid) {
		t.Fatal("invalid proof was not rejected", err)
	}
	if err = passkeyFailure(apperrors.ErrRecordNotFound); !errors.Is(err, apperrors.ErrAuthenticationDenied) {
		t.Fatal("missing account was not rejected", err)
	}
}

// assertPasskeyStorageCause 验证稳定的分类和类型化数据库故障的保存情况
func assertPasskeyStorageCause(t *testing.T, err error, cause *pq.Error) {
	t.Helper()
	var original *pq.Error
	if !errors.Is(err, apperrors.ErrDatabaseUnavailable) || !errors.Is(err, cause) || !errors.As(err, &original) || original != cause ||
		strings.Contains(err.Error(), "private") {
		t.Fatal("storage failure lost its classification or cause", err)
	}
}

// passkeyStoreHook 读取质询和一次性消耗失败
type passkeyStoreHook struct {
	pending string
	readErr error
	takeErr error
}

// DialHook 在确定性命令响应后保留 Redis 拨号钩子
func (h *passkeyStoreHook) DialHook(next redis.DialHook) redis.DialHook { return next }

// ProcessHook 在没有网络连接的情况下，仅返回独立的质询响应
func (h *passkeyStoreHook) ProcessHook(redis.ProcessHook) redis.ProcessHook {
	return func(_ context.Context, cmd redis.Cmder) error {
		if cmd.Name() == "get" {
			if h.readErr != nil {
				return h.readErr
			}
			cmd.(*redis.StringCmd).SetVal(h.pending)
			return nil
		}
		return h.takeErr
	}
}

// ProcessPipelineHook 在隔离的质询测试数据之外保持流程行为
func (h *passkeyStoreHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

// TestPasskeyChallengeFailuresDistinguishConsumption 验证读取和消耗中断与过期的凭证是分开的
func TestPasskeyChallengeFailuresDistinguishConsumption(t *testing.T) {
	oldR, oldC := cache.R, cache.C
	t.Cleanup(func() { cache.R, cache.C = oldR, oldC })
	if err := security.Init(base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901")), 1); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(passkeyChallenge{Kind: "login", Audience: "account", Browser: security.Digest("")})
	if err != nil {
		t.Fatal(err)
	}

	// 使用相同的质询来区分查找失败和消费失败
	for _, tc := range []struct {
		name                         string
		readErr, takeErr, errorClass error
	}{
		{"read outage", context.DeadlineExceeded, nil, apperrors.ErrCacheUnavailable},
		{"consume outage", nil, context.DeadlineExceeded, apperrors.ErrCacheUnavailable},
		{"expired challenge", redis.Nil, nil, apperrors.ErrAuthenticationDenied},
		{"consumed challenge", nil, redis.Nil, apperrors.ErrAuthenticationDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cache.R = redis.NewClient(&redis.Options{Addr: "unused.invalid:6379", MaxRetries: -1})
			defer cache.R.Close()
			cache.R.AddHook(&passkeyStoreHook{pending: string(raw), readErr: tc.readErr, takeErr: tc.takeErr})
			cache.C, err = cask.New(cache.R, "cerunite")

			if err != nil {
				t.Fatal(err)
			}
			_, err := takePasskey(context.Background(), "challenge", "login", BrowserAuthentication{})
			cause := tc.readErr
			if cause == nil {
				cause = tc.takeErr
			}
			if !errors.Is(err, tc.errorClass) || !errors.Is(err, cause) {
				t.Fatal("challenge failure misclassified", err)
			}
		})
	}
}
