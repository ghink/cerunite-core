package management_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/handler/managementapi"

	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"github.com/gofiber/fiber/v3"
)

// TestManagementQueryFollowsRouteDeclaration 独立于 URL 路径独立检查策略
func TestManagementQueryFollowsRouteDeclaration(t *testing.T) {
	app := testutil.App()
	app.Get("/relocated", managementapi.ReadWithQuery("page"), func(c fiber.Ctx) error { return c.SendStatus(http.StatusNoContent) })
	app.Get("/management/v1/clients", managementapi.Read, func(c fiber.Ctx) error { return c.SendStatus(http.StatusNoContent) })

	for _, tc := range []struct {
		path   string
		status int
	}{
		{"/relocated?page=1", http.StatusUnauthorized},
		{"/relocated?page=1&page=2", http.StatusBadRequest},
		{"/relocated?q=name", http.StatusBadRequest},
		{"/management/v1/clients?page=1", http.StatusBadRequest},
		{"/management/v1/clients", http.StatusUnauthorized},
	} {
		response, err := app.Test(httptest.NewRequest(http.MethodGet, tc.path, nil))
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != tc.status {
			t.Fatalf("request %s returned %d, want %d", tc.path, response.StatusCode, tc.status)
		}
	}
}
