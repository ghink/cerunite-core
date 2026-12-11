package auth_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/handler/browserauth"
	"git.ghink.net/ghink/cerunite-core/internal/handler/middleware"
	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"git.ghink.net/ghink/cerunite-core/internal/testutil/testenv"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// authenticationFixture 保存浏览器状态以及隔离的短信记录
type authenticationFixture struct {
	app        *fiber.App
	codes      chan string
	cookies    map[string]*http.Cookie
	csrf       string
	origin     string
	user       *model.User
	uid        string
	registered map[string]any
}

// newAuthenticationFixture 准备隔离的存储、签名后的短信端点以及路由
func newAuthenticationFixture(t *testing.T) *authenticationFixture {
	t.Helper()
	redisAddress := os.Getenv("CERUNITE_TEST_REDIS")
	if redisAddress == "" {
		testenv.Unavailable(t, "set CERUNITE_TEST_REDIS for integration tests")
	}
	testutil.UsePostgreSQL(t)
	encryptionKey := make([]byte, 32)
	if _, err := rand.Read(encryptionKey); err != nil {
		t.Fatal(err)
	}
	fixture := &authenticationFixture{codes: make(chan string, 8), cookies: map[string]*http.Cookie{}, origin: "http://localhost:3000"}
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fixture.serveSMS(t, w, r) }))
	t.Cleanup(webhook.Close)
	configureAuthentication(t, redisAddress, webhook.URL, encryptionKey)
	fixture.app = authenticationTestApp()
	return fixture
}

// configureAuthentication 初始化存储和短信投递，使用隔离设置
func configureAuthentication(t *testing.T, redisAddress, webhookURL string, encryptionKey []byte) {
	t.Helper()
	cfg := fmt.Sprintf(`development: true
urls:
  api: http://localhost:8080
  account: http://localhost:3000
redis:
  address: %q
  db: 14
security:
  encryption_key: %q
  signing_key_file: %q
  rp_id: localhost`, redisAddress, base64.StdEncoding.EncodeToString(encryptionKey), filepath.Join(t.TempDir(), "test.pem"))

	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	if err := config.Load(path, nil); err != nil {
		t.Fatal(err)
	}
	if err := security.Init(config.Get().Security.EncryptionKey, 2); err != nil {
		t.Fatal(err)
	}

	// 在共享缓存之前，初始化已签名的短信连接器
	testutil.Connector(t, "sms", map[string]any{"endpoint": webhookURL}, map[string]string{
		"authentication_header": "Bearer test-webhook-token", "signing_secret": "test-webhook-secret",
	})
	if _, err := database.E.Exec(`UPDATE instance_settings SET value=value || '{"account_session_minutes":60}'::jsonb WHERE key='identity'`); err != nil {
		t.Fatal(err)
	}
	if err := cache.Init(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cache.Cleanup)
}

// serveSMS 验证签名的提供者信封并记录验证代码
func (fixture *authenticationFixture) serveSMS(t *testing.T, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	body, _ := io.ReadAll(r.Body)
	timestamp := r.Header.Get("X-Cerunite-Timestamp")
	mac := hmac.New(sha256.New, []byte("test-webhook-secret"))
	mac.Write([]byte(data.StrConcat(timestamp, ".")))
	mac.Write(body)
	if r.Header.Get("Authorization") != "Bearer test-webhook-token" ||
		r.Header.Get("X-Cerunite-Signature") != data.StrConcat("sha256=", hex.EncodeToString(mac.Sum(nil))) {
		t.Error("invalid webhook signature")
		w.WriteHeader(401)
		return
	}

	var payload struct {
		To         string            `json:"to"`
		Purpose    string            `json:"purpose"`
		Parameters map[string]string `json:"template_parameters"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Error(err)
	}
	if payload.To != "+12025550183" || payload.Purpose == "" || len(payload.Parameters["code"]) != 6 {
		t.Error("unexpected SMS payload")
	}
	fixture.codes <- payload.Parameters["code"]
	w.WriteHeader(204)
}

// authenticationTestApp 注册身份验证和受保护账号路由
func authenticationTestApp() *fiber.App {
	app := testutil.App()
	app.Get("/session", browserauth.Session)
	app.Post("/code", browserauth.Code)
	app.Post("/register", browserauth.Register)
	app.Post("/login", browserauth.Login)
	app.Post("/mfa", browserauth.MFA)
	app.Post("/reset", browserauth.Reset)
	app.Post("/code/login", browserauth.CodeLogin)
	app.Post("/passkey/begin", browserauth.PasskeyBegin)
	app.Post("/passkey/finish", browserauth.PasskeyFinish)
	group := app.Group("/account", middleware.RequireAccount)
	group.Post("/totp/begin", browserauth.BeginAccountTOTP)
	group.Post("/totp/confirm", browserauth.ConfirmAccountTOTP)
	group.Post("/password", browserauth.AccountPassword)
	app.Post("/auth/reauth", middleware.RequireSession, browserauth.Reauth)
	group.Post("/passkeys/begin", browserauth.BeginAccountPasskey)
	group.Post("/passkeys/finish", browserauth.FinishAccountPasskey)
	group.Post("/passkeys/elevation", browserauth.ElevatePasskeyBegin)
	return app
}

// request 执行一次浏览器操作，并更新其 Cookie 和 CSRF 状态
func (fixture *authenticationFixture) request(t *testing.T, route string, payload any, want int) map[string]any {
	t.Helper()
	var body io.Reader
	method := "GET"
	if payload != nil {
		encoded, _ := json.Marshal(payload)
		body = bytes.NewReader(encoded)
		method = "POST"
	}
	req := httptest.NewRequest(method, data.StrConcat("http://localhost:8080", route), body)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", fixture.origin)
	req.Header.Set("X-CSRF-Token", fixture.csrf)
	req.Header.Set("X-Cerunite-Client", "web")
	for _, cookie := range fixture.cookies {
		req.AddCookie(cookie)
	}

	resp, err := fixture.app.Test(req, fiber.TestConfig{Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		t.Fatalf("%s: status %d want %d: %s", route, resp.StatusCode, want, data)
	}

	// 验证并保留此操作返回的浏览器凭据
	for _, cookie := range resp.Cookies() {
		if cookie.Domain != "" || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode {
			t.Fatal("unsafe session/browser cookie")
		}
		if cookie.MaxAge < 0 {
			delete(fixture.cookies, cookie.Name)
		} else {
			fixture.cookies[cookie.Name] = cookie
		}
	}

	result := map[string]any{}
	_ = json.Unmarshal(data, &result)
	if token, ok := result["csrf_token"].(string); ok {
		fixture.csrf = token
	}
	return result
}

// clearAuthenticationCodeLimit 清除接收方的测试数据代码投递限制
func clearAuthenticationCodeLimit() {
	_ = cache.R.Del(context.Background(), testutil.Must(cache.Key("limit:code-destination", security.Digest("+12025550183")))).Err()
}
