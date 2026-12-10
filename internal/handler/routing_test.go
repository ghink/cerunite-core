package handler

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/handler/middleware"
	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	authsvc "git.ghink.net/ghink/cerunite-core/internal/service/auth"
	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// oversizedListenerResponse 读取听众的拒绝信息，但不发送广告内容
func oversizedListenerResponse(t *testing.T, path, origin, length string) (*http.Response, string) {
	t.Helper()
	app := fiber.New(routingConfig())
	installRequestBodyLimits(app, "https://account.example.test")
	server, client := net.Pipe()
	defer client.Close()

	// 保持请求体内容不写入，这样 Late Size 检查将会超时
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = app.Server().ServeConn(server)
	}()
	if err := client.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	request := data.StrConcat("POST ", path, " HTTP/1.1\r\nHost: api.example.test\r\nOrigin: ", origin, "\r\nContent-Length: ", length, "\r\n\r\n")
	if _, err := io.WriteString(client, request); err != nil {
		t.Fatal(err)
	}

	response, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized request returned %d %q: %v", response.StatusCode, body, err)
	}
	<-done
	return response, string(body)
}

// TestManagementBodyLimitRejectsBeforeReading 验证隔离的管理错误格式
func TestManagementBodyLimitRejectsBeforeReading(t *testing.T) {
	response, body := oversizedListenerResponse(t, "/management/token", "https://account.example.test", "4097")
	if !strings.Contains(body, "invalid_request") || response.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("management refusal did not retain its protocol boundary")
	}
}

// TestBrowserBodyLimitSharesErrorsWithAccountOrigin 验证监听器是否遵守浏览器源策略
func TestBrowserBodyLimitSharesErrorsWithAccountOrigin(t *testing.T) {
	const account = "https://account.example.test"
	for _, origin := range []string{account, "https://other.example.test"} {
		response, _ := oversizedListenerResponse(t, "/api/v1/auth/login", origin, "65537")
		allowed := response.Header.Get("Access-Control-Allow-Origin")
		if origin == account && (allowed != account || response.Header.Get("Access-Control-Allow-Credentials") != "true") ||
			origin != account && allowed != "" {
			t.Fatal("unexpected browser origin decision", origin, allowed)
		}
	}
}

// routingConfig 验证内存中测试对端的信任，并将其作为代理来返回服务器设置
func routingConfig(trusted ...string) fiber.Config {
	cfg := &config.Config{}
	cfg.Server.TrustedProxies = trusted
	return applicationConfig(cfg)
}

// routingResponse 发送请求并返回其状态和内容
func routingResponse(t *testing.T, app *fiber.App, method, path, forwarded string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	if forwarded != "" {
		req.Header.Set("X-Forwarded-For", forwarded)
	}

	res, err := app.Test(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()

	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, string(body)
}

// TestClientAddressIgnoresForgedForwardingValues 验证只有经过验证的地址才能达到限流和审计记录的要求
func TestClientAddressIgnoresForgedForwardingValues(t *testing.T) {
	for _, tc := range []struct {
		name      string
		trusted   []string
		forwarded string
		want      string
	}{
		{"single forwarded address", []string{"0.0.0.0"}, "203.0.113.9", "203.0.113.9"},
		{"forged text before the proxy value", []string{"0.0.0.0"}, "evil-string-1234, 203.0.113.9", "203.0.113.9"},
		{"forged address before the proxy value", []string{"0.0.0.0"}, "198.51.100.7, 203.0.113.9", "203.0.113.9"},
		{"trusted hop after the client", []string{"0.0.0.0", "10.0.0.2"}, "203.0.113.9, 10.0.0.2", "203.0.113.9"},
		{"IPv6 client", []string{"0.0.0.0"}, "2001:db8::1", "2001:db8::1"},
		{"only invalid values", []string{"0.0.0.0"}, "not-an-address", "0.0.0.0"},
		{"untrusted direct peer", nil, "203.0.113.9", "0.0.0.0"},
		{"no forwarding header", []string{"0.0.0.0"}, "", "0.0.0.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app := fiber.New(routingConfig(tc.trusted...))
			app.Get("/address", func(c fiber.Ctx) error { return c.SendString(c.IP()) })

			status, body := routingResponse(t, app, "GET", "/address", tc.forwarded)
			if status != 200 || body != tc.want {
				t.Fatalf("client address %q status %d, want %q", body, status, tc.want)
			}
		})
	}
}

// TestAdministratorAudienceIgnoresPathCase 验证受众取自路由组，并拒绝大小写不符的路径
func TestAdministratorAudienceIgnoresPathCase(t *testing.T) {
	app := fiber.New(routingConfig())
	audience := func(c fiber.Ctx) error { return c.SendString(authsvc.BrowserAudience(c.Context())) }
	api := app.Group("/api/v1")
	api.Get("/auth/session", audience)
	api.Group("/admin-auth", browsertransport.AdminAudience).Post("/elevate", audience)
	api.Group("/admin", browsertransport.AdminAudience).Get("/users", audience)

	for _, tc := range []struct {
		method string
		path   string
		status int
		want   string
	}{
		{"GET", "/api/v1/auth/session", 200, "account"},
		{"POST", "/api/v1/admin-auth/elevate", 200, "admin"},
		{"GET", "/api/v1/admin/users", 200, "admin"},
		{"POST", "/API/V1/ADMIN-AUTH/elevate", 404, ""},
		{"POST", "/api/v1/Admin-Auth/elevate", 404, ""},
		{"GET", "/api/v1/ADMIN/users", 404, ""},
		{"GET", "/API/V1/auth/session", 404, ""},
	} {
		status, body := routingResponse(t, app, tc.method, tc.path, "")
		if status != tc.status || (tc.status == 200 && body != tc.want) {
			t.Fatalf("%s %s returned %d %q, want %d %q", tc.method, tc.path, status, body, tc.status, tc.want)
		}
	}
}

// TestElevationRequiresAdministratorAudience 验证升级处理程序是否拒绝没有声明受众的路由
func TestElevationRequiresAdministratorAudience(t *testing.T) {
	app := fiber.New(routingConfig())
	app.Post("/api/v1/elevate", middleware.RequireElevation, func(c fiber.Ctx) error { return c.SendStatus(200) })

	if status, _ := routingResponse(t, app, "POST", "/api/v1/elevate", ""); status != 403 {
		t.Fatalf("elevation without the administrator audience returned %d", status)
	}
}

// TestRequestHeadersWithinTheLimitAreAccepted 验证长协议参数在过大的标头被拒绝时是否适用
func TestRequestHeadersWithinTheLimitAreAccepted(t *testing.T) {
	app := fiber.New(routingConfig())
	app.Get("/end_session", func(c fiber.Ctx) error { return c.SendStatus(200) })

	for _, tc := range []struct {
		name   string
		length int
	}{
		{"typical logout hint", 1200},
		{"hint beyond the former four kibibyte buffer", 6000},
		{"longest permitted client identifier with a hint", 12000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := data.StrConcat("/end_session?id_token_hint=", strings.Repeat("a", tc.length))

			if status, _ := routingResponse(t, app, "GET", path, ""); status != 200 {
				t.Fatalf("request with %d parameter bytes returned %d", tc.length, status)
			}
		})
	}

	// 内存传输层将拒绝的标头块报告为读取失败，或显示状态为 431
	path := data.StrConcat("/end_session?id_token_hint=", strings.Repeat("a", requestHeaderLimit+1024))
	response, err := app.Test(httptest.NewRequest("GET", path, nil))

	if err == nil {
		defer response.Body.Close()

		if response.StatusCode != 431 {
			t.Fatalf("oversized request headers returned %d", response.StatusCode)
		}
	}
}

// TestHealthRouteSkipsRequestPreparation 在语言和密钥检查之前，验证活跃路由的响应
func TestHealthRouteSkipsRequestPreparation(t *testing.T) {
	base := newBoundaryFixture(t)
	request := httptest.NewRequest("GET", "http://localhost:8080/healthz", nil)
	response, err := base.app.Test(request)

	if err != nil {
		t.Fatal(err)
	}

	defer response.Body.Close()

	if response.StatusCode != 200 || response.Header.Get("Content-Language") != "" {
		t.Fatalf("health route returned %d with language %q", response.StatusCode, response.Header.Get("Content-Language"))
	}
	for name, expected := range map[string]string{
		"X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store", "X-Frame-Options": "DENY",
	} {
		if actual := response.Header.Get(name); actual != expected {
			t.Fatalf("health route returned %s %q, want %q", name, actual, expected)
		}
	}

	// 其他路由仍然会协商接口语言
	request = httptest.NewRequest("GET", "http://localhost:8080/.well-known/openid-configuration", nil)
	discovery, err := base.app.Test(request)

	if err != nil {
		t.Fatal(err)
	}

	defer discovery.Body.Close()

	if discovery.Header.Get("Content-Language") == "" {
		t.Fatal("protocol route lost its negotiated language")
	}
}
