package handler

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/handler/middleware"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"github.com/gofiber/fiber/v3"
	"github.com/valyala/fasthttp"
)

// TestRegisteredRoutePolicy 验证实际端点注册信息与早期策略是否一致
func TestRegisteredRoutePolicy(t *testing.T) {
	var images, sessions, oauth int
	for _, route := range registeredRoutes() {
		path := strings.ReplaceAll(route.Path, ":uid", "abc123456789")
		classification := classifyRoute(route.Method, path)
		image := route.Handler == "handler/browserauth.UploadAccountAvatar" || route.Handler == "handler/adminapi.UserAvatarUpload"
		session := route.Method == http.MethodGet && route.Handler == "handler/browserauth.Session"
		management := route.Handler == "handler/managementapi.Token" || route.Handler == "handler/managementapi.RevokeToken"
		templates := route.Handler == "handler/adminapi.UpdateSettings" ||
			route.Handler == "handler/adminapi.CreateClient" || route.Handler == "handler/adminapi.UpdateClient"
		if classification.templateSettings != templates {
			t.Fatalf("wrong template budget for %s %s", route.Method, route.Path)
		}
		if classification.avatarBytes != image || classification.rejection.SessionProbe != session ||
			(classification.errors == machineOAuthErrorFormat) != management {
			t.Fatalf("early policy differs from the handler of %s %s", route.Method, route.Path)
		}

		if image {
			images++
		}
		if session {
			sessions++
		}
		if management {
			oauth++
		}
	}
	if images != 2 || sessions != 2 || oauth != 2 {
		t.Fatalf("expected two registered uploads, probes and OAuth operations, got %d, %d, %d", images, sessions, oauth)
	}
}

// TestRequestContentDecoding 验证只有已解码的输入才会继续传递给下一个处理程序
func TestRequestContentDecoding(t *testing.T) {
	plain := []byte("sample")
	compressed := fasthttp.AppendGzipBytes(nil, plain)
	app := fiber.New(fiber.Config{ErrorHandler: renderError})
	app.Use(limitRequestBody)
	calls := 0
	app.Post("/", func(c fiber.Ctx) error {
		calls++
		if c.Get(fiber.HeaderContentEncoding) != "" || c.Request().Header.ContentLength() != len(plain) {
			t.Fatal("decoded request retained encoded representation headers")
		}
		return c.Send(c.Body())
	})

	// 将支持的和被拒绝的表示形式提交到相同的路由
	for _, tc := range []struct {
		encoding string
		body     []byte
		status   int
	}{
		{"X-Gzip, identity, gzip", fasthttp.AppendGzipBytes(nil, compressed), 200},
		{"gzip", nil, 400},
		{"unknown", plain, 415},
	} {
		req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(tc.body))
		req.Header.Set(fiber.HeaderContentEncoding, tc.encoding)
		res, err := app.Test(req)
		if err != nil {
			t.Fatal(err)
		}

		body, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || res.StatusCode != tc.status || tc.status == 200 && !bytes.Equal(body, plain) {
			t.Fatalf("content coding %s returned status %d", tc.encoding, res.StatusCode)
		}
	}
	if calls != 1 || !errors.Is(requestDecodingFailure(fasthttp.ErrBodyTooLarge), apperrors.ErrRequestTooLarge) {
		t.Fatal("request body admission or size classification changed")
	}
}

// TestRoutePolicyMalformedPaths 检查接近错误的记录，保留正常的处理和拒绝规则
func TestRoutePolicyMalformedPaths(t *testing.T) {
	for _, test := range []struct {
		method string
		path   string
		scope  middleware.AuditScope
	}{
		{http.MethodPost, "/api/v1/account/avatar/", middleware.AuditBrowser},
		{http.MethodPost, "/api/v1/account/avatar/other", middleware.AuditBrowser},
		{http.MethodPost, "/api/v1/admin/users/invalid/avatar", middleware.AuditBrowser},
		{http.MethodPost, "/api/v1/admin/users/abc123456789/avatar/", middleware.AuditBrowser},
		{http.MethodPost, "/api/v1/admin/users/abc123456789//avatar", middleware.AuditBrowser},
		{http.MethodDelete, "/api/v1/account/avatar", middleware.AuditBrowser},

		{http.MethodGet, "/api/v1/auth/session/", middleware.AuditAuthentication},
		{http.MethodHead, "/api/v1/admin-auth/session", middleware.AuditAuthentication},
		{http.MethodGet, "/api/v1/author/session", middleware.AuditBrowser},
		{http.MethodGet, "/api/v10/auth/session", 0},

		{http.MethodPost, "/management/tokens", middleware.AuditManagement},
		{http.MethodPost, "/management/token/", middleware.AuditManagement},
		{http.MethodPost, "/native/v10/login", 0},
	} {
		value := classifyRoute(test.method, test.path)
		if value.avatarBytes || value.rejection.SessionProbe || value.rejection.Scope != test.scope || value.errors != accountErrorFormat {
			t.Fatalf("%s %s bypassed ordinary request policy", test.method, test.path)
		}
	}
}

// TestRoutePolicyAppliesBeforeRouting 验证路由匹配前会按端点的正文上限拒绝过大的请求
func TestRoutePolicyAppliesBeforeRouting(t *testing.T) {
	app := fiber.New(fiber.Config{ErrorHandler: renderError, CaseSensitive: true})
	app.Use(limitRequestBody)
	app.Use(func(c fiber.Ctx) error { return c.SendStatus(http.StatusNoContent) })

	for _, test := range []struct {
		path   string
		status int
	}{
		{"/api/v1/account/avatar", http.StatusNoContent},
		{"/api/v1/admin/users/abc123456789/avatar", http.StatusNoContent},
		{"/api/v1/admin/users/invalid/avatar", http.StatusRequestEntityTooLarge},
		{"/api/v1/account/avatar/", http.StatusRequestEntityTooLarge},
		{"/api/v1/account/avatars", http.StatusRequestEntityTooLarge},
	} {
		body := strings.NewReader(strings.Repeat("x", 64*1024+1))
		request := httptest.NewRequest(http.MethodPost, test.path, body)

		response, err := app.Test(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()

		if response.StatusCode != test.status {
			t.Fatalf("%s received status %d, expected %d", test.path, response.StatusCode, test.status)
		}
	}
}
