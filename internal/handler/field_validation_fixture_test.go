package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// configurationValidationRequest 从配置补丁中返回真实的本地化错误信息
func configurationValidationRequest(
	t *testing.T, console *adminUserFixture, token, path, locale string, payload any, expected ...int,
) map[string]any {
	t.Helper()
	raw, err := json.Marshal(payload)

	if err != nil {
		t.Fatal(err)
	}

	return configurationValidationRawRequest(t, console, token, "PATCH", path, locale, raw, expected...)
}

// configurationValidationRawRequest 通过配置边界验证被拒绝的原始请求
func configurationValidationRawRequest(
	t *testing.T, console *adminUserFixture, token, method, path, locale string, raw []byte, expected ...int,
) map[string]any {
	t.Helper()
	status := 400

	if len(expected) != 0 {
		status = expected[0]
	}

	prefix := "/api/v1/admin"

	if token != "" {
		prefix = "/management/v1"
	}

	request := httptest.NewRequest(method, data.StrConcat("http://localhost:8080", prefix, path), bytes.NewReader(raw))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept-Language", locale)

	// 使用选定的独立凭据类型执行已注册的边界操作

	if token != "" {
		request.Header.Set("Authorization", data.StrConcat("Bearer ", token))
	} else {
		request.Header.Set("Origin", "http://localhost:3000")
		request.Header.Set("X-Cerunite-Client", "web")
		request.Header.Set("X-CSRF-Token", console.actorSession.CSRF)
		request.AddCookie(&http.Cookie{Name: "cerunite-account", Value: console.accountRaw})
		request.AddCookie(&http.Cookie{Name: "cerunite-admin", Value: console.adminRaw})
	}

	response, err := console.app.Test(request, fiber.TestConfig{Timeout: 10 * time.Second})

	if err != nil {
		t.Fatal(err)
	}

	defer response.Body.Close()
	var envelope map[string]any

	if response.StatusCode != status || json.NewDecoder(response.Body).Decode(&envelope) != nil {
		t.Fatal("configuration validation returned an unexpected status or envelope", response.StatusCode)
	}

	return envelope
}
