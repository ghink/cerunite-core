package management

import (
	"context"
	"database/sql/driver"
	"errors"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httpfault"

	"github.com/lib/pq"
	"github.com/valyala/fasthttp"
	"xorm.io/xorm"
)

// TestBrowserWritePreservesStorageFailure 验证失败，凭据写入操作仅返回了详细的失败信息
func TestBrowserWritePreservesStorageFailure(t *testing.T) {
	upstream := &pq.Error{Code: "08006", Message: "private database connection details"}
	engine := testutil.SQLEngine(t, testutil.SQLFixture{
		Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) { return nil, upstream },
		Exec: func(context.Context, string, []driver.NamedValue) (driver.Result, error) {
			return driver.RowsAffected(1), nil
		},
	})
	previous := database.E
	database.E = engine
	defer func() { database.E = previous }()
	app := testutil.App()
	c := app.AcquireCtx(new(fasthttp.RequestCtx))
	defer app.ReleaseCtx(c)

	browsertransport.BindAuthority(
		c,
		&model.Session{
			Proof:    model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, Second: model.FactorTOTP},
			ID:       "session",
			Audience: "admin",
			MFA:      true,
			AuthTime: time.Now(),
		},
		&model.User{ID: "user", Admin: true},
	)
	authority := browsertransport.AdministratorAuthority(c)

	// 在服务边界上同时执行两条授权路径
	for _, issue := range []func() (CredentialView, string, error){
		func() (CredentialView, string, error) {
			return CreateCredential(c.Context(), engine, authority, "Test credential", 1, "")
		},
		func() (CredentialView, string, error) {
			return RotateCredential(c.Context(), engine, authority, "credential-id", "")
		},
	} {
		view, secret, err := issue()
		var typed *pq.Error

		if !errors.Is(err, upstream) || !errors.Is(err, apperrors.ErrDatabaseUnavailable) || !errors.As(err, &typed) || typed != upstream {
			t.Fatal("storage failure lost its cause", err)
		}
		if status, _, _ := httpfault.Classify(err); status != 503 {
			t.Fatal("storage failure became an authentication response")
		}
		if secret != "" || view != (CredentialView{}) {
			t.Error("failed management credential write returned issuance data")
		}
	}
}

// TestManagementWriteRechecksSessionOrigins 验证正常写入操作和锁定临时会话的拒绝情况
func TestManagementWriteRechecksSessionOrigins(t *testing.T) {
	for _, tc := range []struct {
		name    string
		admin   string
		account string
	}{{"original administrator", "", ""}, {"temporary stored administrator", "support", ""}, {"temporary linked account", "", "support"}} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now().UTC().Truncate(time.Microsecond)
			queries := 0

			// 在重新检查浏览器权限时，更改存储的会话来源
			engine := testutil.SQLEngine(t, testutil.SQLFixture{
				Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
					queries++

					switch queries {
					case 1:
						return testutil.SQLRows([]string{"id", "admin"}, []driver.Value{"user", true}), nil
					case 2:
						return testutil.SQLRows(
							[]string{"id", "user_id", "token_hash", "audience", "mfa", "auth_time", "expires_at", "support_stamp", "authentication"},
							[]driver.Value{"admin-session", "user", "session-hash", "admin", true, now, now.Add(time.Hour), tc.admin,
								`{"version":1,"primary":"password","second":"totp"}`},
						), nil
					case 3:
						return testutil.SQLRows(
							[]string{"id", "user_id", "audience", "expires_at", "support_stamp", "authentication"},
							[]driver.Value{"account-session", "user", "account", now.Add(time.Hour), tc.account, `{"version":1,"primary":"password"}`},
						), nil
					case 4:
						return testutil.SQLRows([]string{"clock"}, []driver.Value{now.UnixMicro()}), nil

					default:
						t.Error("unexpected management authorisation query")
						return nil, driver.ErrSkip
					}
				},
				Exec: func(context.Context, string, []driver.NamedValue) (driver.Result, error) {
					return driver.RowsAffected(1), nil
				},
			})
			engine.SetTZDatabase(time.UTC)
			engine.SetTZLocation(time.UTC)
			previous := database.E

			database.E = engine
			defer func() { database.E = previous }()
			app := testutil.App()
			c := app.AcquireCtx(new(fasthttp.RequestCtx))
			defer app.ReleaseCtx(c)
			c.Request().Header.SetCookie(auth.CookieName("account"), "account-token")
			browsertransport.BindAuthority(
				c,
				&model.Session{
					Proof:    model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, Second: model.FactorTOTP},
					ID:       "admin-session",
					UserID:   "user",
					Audience: "admin",

					TokenHash: "session-hash",
					MFA:       true,
					AuthTime:  now,
				},
				&model.User{ID: "user", Admin: true},
			)
			called := false
			err := browserWrite(c.Context(), engine, browsertransport.AdministratorAuthority(c), func(*xorm.Session, *model.User) error { called = true; return nil })
			original := tc.admin == "" && tc.account == ""

			if called != original || original && err != nil || !original && !errors.Is(err, apperrors.ErrOriginalAuthenticationRequired) {
				t.Fatal("management mutation did not enforce locked original authority", called, err)
			}
		})
	}
}
