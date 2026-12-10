package auth

import (
	"context"
	"database/sql/driver"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/infra/logger"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"github.com/lib/pq"
	"github.com/lib/pq/pqerror"
	"github.com/redis/go-redis/v9"
	"github.com/valyala/fasthttp"
	"xorm.io/xorm"
)

// TestRequestLinkPreservesQueueFailure 在不查询账号的情况下，保留持久队列失败的情况
func TestRequestLinkPreservesQueueFailure(t *testing.T) {
	if err := security.Init(base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901")), 1); err != nil {
		t.Fatal(err)
	}

	cause := &pq.Error{Code: "08006", Message: "private database diagnostics"}
	engine := testutil.SQLEngine(t, testutil.SQLFixture{Exec: func(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
		if !strings.Contains(query, "INSERT INTO auth_link_requests") {
			t.Fatal("link request performed account-dependent work")
		}

		return nil, cause
	}})
	previousE, previousR := database.E, cache.R
	database.E, cache.R = engine, testutil.RateLimitRedis(t, 1, nil)
	defer func() { database.E, cache.R = previousE, previousR }()
	app := testutil.App()
	c := app.AcquireCtx(new(fasthttp.RequestCtx))
	defer app.ReleaseCtx(c)
	err := RequestEmailLink(c.Context(), "user@example.test", "login", "", BrowserAuthentication{Address: c.IP(), EnsureBrowser: security.Token})
	var typed *pq.Error

	if !errors.Is(err, cause) || !errors.Is(err, apperrors.ErrLinkRequestQueue) || !errors.As(err, &typed) || typed != cause {
		t.Fatal("link request discarded its durable queue failure", err)
	}
}

// TestLinkUserPreservesStorageFailures 检查数据库错误并分类已删除账号
func TestLinkUserPreservesStorageFailures(t *testing.T) {
	upstream := &pq.Error{Code: "08006", Message: "private database diagnostics"}

	for _, tc := range []struct {
		name  string
		cause error
		want  error
	}{{"database unavailable", upstream, apperrors.ErrDatabaseUnavailable}, {"deleted account", nil, apperrors.ErrAuthenticationVerification}} {
		t.Run(tc.name, func(t *testing.T) {
			engine := testutil.SQLEngine(t, testutil.SQLFixture{Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
				if tc.cause != nil {
					return nil, tc.cause
				}

				return testutil.SQLRows([]string{"id"}), nil
			}})
			previous := database.E
			database.E = engine
			defer func() { database.E = previous }()
			app := testutil.App()
			c := app.AcquireCtx(new(fasthttp.RequestCtx))
			defer app.ReleaseCtx(c)
			id := "user"
			_, err := linkUser(c.Context(), &OneTimeLink{UserID: &id, Purpose: "login"})

			if !errors.Is(err, tc.want) || strings.Contains(err.Error(), "private") {
				t.Fatal("link lookup changed failure classification", err)
			}

			var typed *pq.Error

			if tc.cause != nil && (!errors.Is(err, tc.cause) || !errors.As(err, &typed) || typed != upstream) {
				t.Fatal("link lookup discarded its database cause", err)
			}
		})
	}
}

// TestLinkCommitPreservesStorageFailures 检查账号锁定和邀请冲突的映射
func TestLinkCommitPreservesStorageFailures(t *testing.T) {
	for _, tc := range []struct {
		name    string
		purpose string
		code    pqerror.Code
		want    error
	}{
		{"account lock unavailable", "login", "08006", apperrors.ErrDatabaseUnavailable},
		{"invitation insert unavailable", "invite", "08006", apperrors.ErrDatabaseUnavailable},
		{"invitation identifier conflict", "invite", "23505", apperrors.ErrAccountAlreadyExists},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cause := &pq.Error{Code: tc.code, Message: "private database diagnostics"}

			// 读取当前策略并拒绝选定账号的该操作
			engine := testutil.SQLEngine(t, testutil.SQLFixture{
				Query: func(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
					if strings.Contains(query, "instance_settings") {
						return testutil.SQLRows([]string{"value", "revision"}), nil
					}
					return nil, cause
				},
				Exec: func(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
					if strings.Contains(query, `INSERT INTO "users"`) {
						return nil, cause
					}

					return driver.RowsAffected(1), nil
				},
			})

			previous := database.E
			database.E = engine
			defer func() { database.E = previous }()
			app := testutil.App()
			c := app.AcquireCtx(new(fasthttp.RequestCtx))
			defer app.ReleaseCtx(c)

			err := database.Transact(c.Context(), engine, func(tx *xorm.Session) error {
				return writeLink(c.Context(), tx, &OneTimeLink{Hash: "link", Purpose: tc.purpose}, &model.User{ID: "user"}, policy.PasswordWrite{Hash: "hash"}, c.IP())
			})
			var typed *pq.Error

			if !errors.Is(err, tc.want) || !errors.Is(err, cause) || !errors.As(err, &typed) || typed != cause || strings.Contains(err.Error(), "private") {
				t.Fatal("link commit discarded its database classification or cause", err)
			}
		})
	}
}

// TestLinkResetRetainsPostCommitUnlockFailure 检查缓存失败后，已提交的重置操作仍然成功
func TestLinkResetRetainsPostCommitUnlockFailure(t *testing.T) {
	if err := security.Init(base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901")), 1); err != nil {
		t.Fatal(err)
	}

	email := "user@example.test"
	user := &model.User{ID: "user", UID: security.UID(), Email: &email, PasswordHash: "old-hash"}
	audited := false

	// 让账号更新和审计成功提交，单独观察随后清理缓存的失败
	engine := testutil.SQLEngine(t, testutil.SQLFixture{
		Query: func(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
			if strings.HasPrefix(query, "INSERT INTO audits") {
				audited = true
				return testutil.SQLRows([]string{"id", "created_at"}, []driver.Value{int64(1), time.Now()}), nil
			}

			if strings.HasPrefix(query, "UPDATE oidc_rp_sessions") {
				return testutil.SQLRows([]string{"sid", "backchannel_uri"}), nil
			}
			if strings.Contains(query, "instance_settings") {
				return testutil.SQLRows([]string{"value", "revision"}), nil
			}
			return testutil.SQLRows([]string{"id", "uid", "email", "password_hash"}, []driver.Value{user.ID, user.UID, email, user.PasswordHash}), nil
		},
		Exec: func(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
			return driver.RowsAffected(1), nil
		},
	})

	client := redis.NewClient(&redis.Options{Addr: "unused.invalid:6379", MaxRetries: -1})
	defer client.Close()
	client.AddHook(&codePolicyHook{t: t, cause: context.DeadlineExceeded})
	previousE, previousR := database.E, cache.R
	database.E, cache.R = engine, client
	defer func() { database.E, cache.R = previousE, previousR }()
	ctx, failure := logger.WithRequestFailure(context.Background())
	err := commitResetLink(ctx, &OneTimeLink{Hash: "link", Purpose: "reset", Email: email}, user, "", policy.PasswordWrite{Hash: "new-hash"}, "")

	if err != nil || !audited {
		t.Fatal("cache failure changed the durable password reset result", err, audited)
	}
	if retained := failure.Retained(); !errors.Is(retained, context.DeadlineExceeded) || !errors.Is(retained, apperrors.ErrPolicyCacheUnavailable) {
		t.Fatal("password reset discarded its post-commit unlock failure", retained)
	}
}
