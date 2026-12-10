package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// verificationResponse 在不打印包含凭证的响应数据的情况下捕获公开结果
type verificationResponse struct {
	ErrorKey      string         `json:"error_key"`
	RetryAfter    string         `json:"-"`
	ExposeHeaders string         `json:"-"`
	Message       string         `json:"msg"`
	Data          map[string]any `json:"data"`
}

// verificationRequest 发送一个本地化的身份验证请求，并保留浏览器状态
func verificationRequest(t *testing.T, browser *credentialBrowser, locale, path string, payload any, status int) verificationResponse {
	t.Helper()
	raw, err := json.Marshal(payload)

	if err != nil {
		t.Fatal(err)
	}

	// 在已注册的 HTTP 边界中携带浏览器和本地化标头
	request := httptest.NewRequest(http.MethodPost, data.StrConcat("http://localhost:8080/api/v1", path), bytes.NewReader(raw))
	request.Header.Set("Origin", "http://localhost:3000")
	request.Header.Set("X-Cerunite-Client", "web")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept-Language", locale)
	request.Header.Set("X-CSRF-Token", browser.csrf)

	for _, cookie := range browser.cookies {
		request.AddCookie(cookie)
	}

	response, err := browser.app.Test(request, fiber.TestConfig{Timeout: 10 * time.Second})

	if err != nil {
		t.Fatal(err)
	}

	defer response.Body.Close()

	if response.StatusCode != status {
		t.Fatal("unexpected verification HTTP status", path, response.StatusCode, status)
	}

	for _, cookie := range response.Cookies() {
		browser.cookies[cookie.Name] = cookie
	}

	var result verificationResponse

	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}

	result.RetryAfter = response.Header.Get("Retry-After")
	result.ExposeHeaders = response.Header.Get("Access-Control-Expose-Headers")

	if csrf, ok := result.Data["csrf_token"].(string); ok {
		browser.csrf = csrf
	}

	return result
}

// expireVerificationLock 仅推进孤立账号的持久锁定截止日期
func expireVerificationLock(t *testing.T, userID, purpose string) {
	t.Helper()
	_, err := database.E.Exec("UPDATE auth_verification_attempts SET locked_until=now()-interval '1 second' WHERE user_id=? AND purpose=?", userID, purpose)

	if err != nil {
		t.Fatal(err)
	}
}
