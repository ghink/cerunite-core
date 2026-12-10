package handler

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// resetIssuerQuota 为独立的集成场景提供一个新的地址窗口
func resetIssuerQuota(t *testing.T) {
	t.Helper()
	key := testutil.Must(cache.Key("limit:protocol-ip", "0.0.0.0"))
	if err := cache.R.Del(t.Context(), key).Err(); err != nil {
		t.Fatal(err)
	}
}

// installQuotaFixture 为已注册的处理器提供一个独立的速率计数器
func installQuotaFixture(t *testing.T, count int64, failure error) {
	t.Helper()
	previous := cache.R
	t.Cleanup(func() { cache.R = previous })
	key := base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
	if err := security.Init(key, 1); err != nil {
		t.Fatal(err)
	}
	cache.R = testutil.RateLimitRedis(t, count, failure)
}

// TestIssuerQuotaRejectsBeforeDispatch 保留 OAuth 响应，不修改浏览器绑定
func TestIssuerQuotaRejectsBeforeDispatch(t *testing.T) {
	for _, tc := range []struct {
		name   string
		count  int64
		cause  error
		status int
		delay  string
	}{
		{"exhausted quota", 241, nil, 429, "60"},
		{"limit failure", 0, context.DeadlineExceeded, 503, "3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			installQuotaFixture(t, tc.count, tc.cause)
			app := fiber.New(routingConfig())
			registerProtocolRoutes(app)

			for _, path := range []string{"/authorize", "/oauth/token", "/keys", issuerDiscoveryPath} {
				method := http.MethodGet
				if path == "/oauth/token" {
					method = http.MethodPost
				}
				response, err := app.Test(httptest.NewRequest(method, path, nil))
				if err != nil {
					t.Fatal(err)
				}

				var body map[string]string
				err = json.NewDecoder(response.Body).Decode(&body)
				response.Body.Close()
				if err != nil || response.StatusCode != tc.status || len(body) != 1 || body["error"] != "temporarily_unavailable" {
					t.Fatal("unexpected protocol failure", path, response.StatusCode, body, err)
				}
				if response.Header.Get("Set-Cookie") != "" || response.Header.Get("Cache-Control") != "no-store" ||
					response.Header.Get("Retry-After") != tc.delay || response.Header.Get("Access-Control-Allow-Origin") != "*" {
					t.Fatal("unexpected protocol failure headers", path)
				}
			}
		})
	}
}

// TestNativeAddressQuotaRunsBeforeBinding 在输入读取之前拒绝请求
func TestNativeAddressQuotaRunsBeforeBinding(t *testing.T) {
	installQuotaFixture(t, 601, nil)
	app := fiber.New(routingConfig())
	registerNativeRoutes(app)
	response, err := app.Test(httptest.NewRequest(http.MethodPost, data.StrConcat(nativeAPIPath, "/result"), nil))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != 429 || response.Header.Get("Retry-After") != "60" {
		t.Fatal("native address quota did not run before input binding")
	}
}

// TestNativeMalformedRequestsIdentifyInvalidInput 验证绑定错误是否保持原生请求类别
func TestNativeMalformedRequestsIdentifyInvalidInput(t *testing.T) {
	installQuotaFixture(t, 1, nil)
	app := fiber.New(routingConfig())
	registerNativeRoutes(app)
	for _, path := range []string{"login", "result", "interaction", "cancel"} {
		request := httptest.NewRequest(http.MethodPost, data.StrConcat(nativeAPIPath, "/", path), strings.NewReader(`{"unexpected":true}`))
		request.Header.Set("Content-Type", "application/json")
		response, err := app.Test(request)
		if err != nil {
			t.Fatal(err)
		}
		var body struct {
			ErrorKey string `json:"error_key"`
		}
		err = json.NewDecoder(response.Body).Decode(&body)
		response.Body.Close()
		if err != nil || response.StatusCode != 400 || body.ErrorKey != "request_invalid" {
			t.Fatal("malformed native request lost its recovery category", path, response.StatusCode, err)
		}
	}
}
