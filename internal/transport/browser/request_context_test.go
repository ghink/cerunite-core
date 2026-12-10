package browser

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"

	"github.com/gofiber/fiber/v3"
)

// TestBrowserRequestAuthorityFollowsDeclaredAudience 检查跨路由边界的独立上下文快照
func TestBrowserRequestAuthorityFollowsDeclaredAudience(t *testing.T) {
	app := fiber.New()
	app.Get("/console", AdminAudience, func(c fiber.Ctx) error {
		original := c.Context()
		user := &model.User{UID: "fixture"}
		session := &model.Session{Audience: "account"}

		BindAuthority(c, session, user)
		c.SetContext(auth.WithSourceApplication(c.Context(), auth.SourceApplication{ID: "verified-client"}))
		boundSession, boundUser := auth.CurrentBrowserAuthority(c.Context())
		_, originalUser := auth.CurrentBrowserAuthority(original)
		if auth.BrowserAudience(c.Context()) != "admin" || boundSession != session || boundUser != user ||
			auth.CurrentSourceApplication(c.Context()).ID != "verified-client" ||
			repository.RequestAuditContext(c.Context()).ClientID != "verified-client" ||
			originalUser != nil || auth.CurrentSourceApplication(original).ID != "" {
			return c.SendStatus(http.StatusInternalServerError)
		}
		return c.SendStatus(http.StatusNoContent)
	})

	app.Get("/api/v1/admin/unbound", func(c fiber.Ctx) error {
		session, user := auth.CurrentBrowserAuthority(c.Context())
		if auth.BrowserAudience(c.Context()) != "account" || session != nil || user != nil || auth.CurrentSourceApplication(c.Context()).ID != "" {
			return c.SendStatus(http.StatusInternalServerError)
		}
		return c.SendStatus(http.StatusNoContent)
	})

	for _, path := range []string{"/console", "/api/v1/admin/unbound"} {
		response, err := app.Test(httptest.NewRequest(http.MethodGet, path, nil))
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusNoContent {
			t.Fatalf("browser authority did not follow the declared audience at %s", path)
		}
	}
}
