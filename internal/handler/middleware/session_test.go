package middleware

import (
	"context"
	"database/sql/driver"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"

	"git.ghink.net/ghink/cerunite-core/internal/handler/browserauth"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httpfault"

	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"github.com/gofiber/fiber/v3"
	"github.com/lib/pq"
)

// TestSessionFailuresPreserveInfrastructureErrors 验证账号和管理员查找失败的情况，并记录其原因
func TestSessionFailuresPreserveInfrastructureErrors(t *testing.T) {
	upstream := &pq.Error{Code: "08006", Message: "database connection failed"}

	for _, tc := range []struct {
		name    string
		route   string
		failAt  int
		missing bool
		want    int
	}{
		{"account session database failure", "account", 1, false, 503},
		{"account user database failure", "account", 2, false, 503},
		{"linked account database failure", "admin", 3, false, 503},
		{"missing account session", "account", 1, true, 401},
		{"missing account user", "account", 2, true, 401},
		{"missing linked account", "admin", 3, true, 401},

		{"elevation database failure", "elevation", 1, false, 503},
		{"missing elevation account", "elevation", 1, true, 401},
		{"session endpoint database failure", "session", 1, false, 503},
		{"missing session endpoint account", "session", 1, true, 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			engine := testutil.SQLEngine(t, testutil.SQLFixture{Query: func(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
				calls++

				// 在选定的权威机构查询中注入存储结果
				if calls == tc.failAt {
					if tc.missing {
						return testutil.SQLRows([]string{"id"}), nil
					}

					return nil, apperrors.WithContext(upstream, "database.query")
				}

				if strings.Contains(query, `"sessions"`) {
					audience := "account"

					if tc.route == "admin" && calls == 1 {
						audience = "admin"
					}

					return testutil.SQLRows(
						[]string{"id", "user_id", "audience", "mfa", "expires_at", "authentication"},
						[]driver.Value{"session", "user", audience, true, time.Now().Add(time.Hour), `{"version":1,"primary":"password","second":"totp"}`},
					), nil
				}

				return testutil.SQLRows([]string{"id", "uid", "admin"}, []driver.Value{"user", "public", true}), nil
			}})
			previous := database.E
			database.E = engine
			defer func() { database.E = previous }()
			var captured error
			app := fiber.New(fiber.Config{ErrorHandler: func(c fiber.Ctx, err error) error {
				captured = err
				status, _, known := httpfault.Classify(err)

				if !known {
					status = 500
				}

				return c.SendStatus(status)
			}})
			path := "/api/v1/account/profile"
			guard := RequireAccount

			if tc.route == "admin" {
				path = "/api/v1/admin/users"
				guard = RequireAdmin
			}

			if tc.route == "elevation" {
				path = "/api/v1/admin-auth/elevate"
				guard = RequireElevation
			}

			if tc.route == "session" {
				path = "/api/v1/auth/session"
				guard = browserauth.Session
			}

			handlers := []any{guard, func(c fiber.Ctx) error { return c.SendStatus(200) }}

			if tc.route == "admin" || tc.route == "elevation" {
				handlers = append([]any{browsertransport.AdminAudience}, handlers...)
			}

			app.Get(path, handlers[0], handlers[1:]...)
			req := httptest.NewRequest("GET", path, nil)

			for _, audience := range []string{"account", "admin"} {
				req.AddCookie(&http.Cookie{Name: auth.CookieName(audience), Value: strings.Repeat("a", 43)})
			}

			response, err := app.Test(req)

			if err != nil {
				t.Fatal(err)
			}

			response.Body.Close()

			if response.StatusCode != tc.want {
				t.Fatalf("status %d want %d; error %v", response.StatusCode, tc.want, captured)
			}

			assertSessionFailure(t, captured, upstream, tc.missing, tc.failAt)
		})
	}
}

// assertSessionFailure 验证应用分类和上游错误标识
func assertSessionFailure(t *testing.T, captured error, upstream *pq.Error, missing bool, failAt int) {
	t.Helper()
	if missing {
		cause := apperrors.ErrAuthenticationDenied
		if failAt == 2 {
			cause = apperrors.ErrRecordNotFound
		}
		if !errors.Is(captured, cause) {
			t.Fatal("rejected session lost its cause")
		}
		return
	}
	var typed *pq.Error

	if !errors.Is(captured, upstream) || !errors.As(captured, &typed) || typed != upstream || !errors.Is(captured, apperrors.ErrDatabaseUnavailable) {
		t.Fatal("lookup lost the application classification or upstream error chain")
	}
	if strings.Contains(captured.Error(), upstream.Message) {
		t.Fatal("public failure exposes upstream text")
	}
	if errors.Is(captured, apperrors.ErrAuthenticationRequired) || errors.Is(captured, apperrors.ErrAccountAuthenticationRequired) {
		t.Fatal("infrastructure failure became rejected credentials")
	}
}
