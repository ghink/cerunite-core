package auth_test

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"

	"git.ghink.net/ghink/cerunite-core/internal/handler/browserauth"
	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/model"

	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"github.com/gofiber/fiber/v3"
)

// TestPasskeyCacheOutageRemainsServerFailure 验证登录和权限提升，保留质询记录以应对中断情况
func TestPasskeyCacheOutageRemainsServerFailure(t *testing.T) {
	oldR, oldC := cache.R, cache.C
	cache.R, cache.C = nil, nil
	t.Cleanup(func() { cache.R, cache.C = oldR, oldC })
	app := testutil.App()
	app.Post("/finish", browserauth.PasskeyFinish)
	app.Post("/elevate", func(c fiber.Ctx) error {
		browsertransport.BindAuthority(c, &model.Session{ID: "session"}, &model.User{ID: "user"})
		return browserauth.ElevatePasskeyFinish(c)
	})
	for _, path := range []string{"/finish", "/elevate"} {
		request := httptest.NewRequest("POST", path, strings.NewReader(`{"challenge_id":"challenge","credential":{}}`))
		request.Header.Set("Content-Type", "application/json")
		response, err := app.Test(request)

		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if response.StatusCode < 500 || strings.Contains(string(body), "verification expired") {
			t.Fatal("store outage misclassified", response.StatusCode, string(body))
		}
	}
}
