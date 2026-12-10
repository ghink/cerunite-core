package handler

import (
	"net"
	"net/http"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"

	"github.com/gofiber/fiber/v3"
	"github.com/valyala/fasthttp"
)

// TestServerUsesTrustedProxyAndExactRoutes 检查 HTTP 监听器配置
func TestServerUsesTrustedProxyAndExactRoutes(t *testing.T) {
	settings := new(config.Config)
	settings.Server.TrustedProxies = []string{"192.0.2.1"}
	app := fiber.New(applicationConfig(settings))
	app.Get("/Visible", func(c fiber.Ctx) error { return c.SendString(c.IP()) })
	serve := app.Handler()
	for _, scenario := range []struct {
		name, path, peer, wantIP string
		wantStatus               int
	}{
		{"trusted proxy", "/Visible", "192.0.2.1", "203.0.113.12", http.StatusOK},
		{"untrusted peer", "/Visible", "192.0.2.2", "192.0.2.2", http.StatusOK},
		{"different casing", "/visible", "192.0.2.1", "", http.StatusNotFound},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var request fasthttp.RequestCtx
			request.Request.Header.SetMethod(http.MethodGet)
			request.Request.Header.Set("X-Forwarded-For", "203.0.113.12")
			request.Request.SetRequestURI(scenario.path)
			request.SetRemoteAddr(&net.TCPAddr{IP: net.ParseIP(scenario.peer), Port: 1234})

			serve(&request)
			if request.Response.StatusCode() != scenario.wantStatus {
				t.Fatalf("status %d, want %d", request.Response.StatusCode(), scenario.wantStatus)
			}
			if scenario.wantIP != "" && string(request.Response.Body()) != scenario.wantIP {
				t.Fatalf("resolved address %q, want %q", request.Response.Body(), scenario.wantIP)
			}
		})
	}
}
