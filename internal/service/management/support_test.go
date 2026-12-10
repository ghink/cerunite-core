package management_test

import (
	"errors"

	"git.ghink.net/ghink/cerunite-core/internal/handler/managementapi"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"

	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"github.com/gofiber/fiber/v3"
	"github.com/valyala/fasthttp"
)

// TestManagementMutationsRejectTemporaryAuthority 在访问数据库之前，先验证创建和轮换操作
func TestManagementMutationsRejectTemporaryAuthority(t *testing.T) {
	previous := database.E
	database.E = nil
	defer func() { database.E = previous }()

	for _, tc := range []struct {
		name string
		run  fiber.Handler
	}{{"create", managementapi.CreateCredential}, {"rotate", managementapi.RotateCredential}} {
		t.Run(tc.name, func(t *testing.T) {
			app := testutil.App()
			c := app.AcquireCtx(new(fasthttp.RequestCtx))
			defer app.ReleaseCtx(c)
			c.Request().Header.SetContentType("application/json")
			c.Request().SetBodyString(`{"name":"Service","expires_in_days":365}`)

			// 在创建永久秘密之前，先拒绝从支持派生出的权限
			browsertransport.BindAuthority(
				c,
				&model.Session{
					Proof:        model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, Second: model.FactorTOTP},
					Audience:     "admin",
					MFA:          true,
					AuthTime:     time.Now(),
					SupportStamp: "support",
				},
				&model.User{ID: "user", Admin: true},
			)

			if err := tc.run(c); !errors.Is(err, apperrors.ErrOriginalAuthenticationRequired) {
				t.Fatal("temporary administrator received a permanent management secret", err)
			}
		})
	}
}
