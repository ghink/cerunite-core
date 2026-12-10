package handler

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/service/policy"

	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// deviceTestGrant 标识标准设备代码令牌授权
const deviceTestGrant = "urn:ietf:params:oauth:grant-type:device_code"

// deviceFixture 保留一个设备场景的浏览器权限和公共应用权限
type deviceFixture struct {
	app     *fiber.App
	key     *rsa.PublicKey
	email   string
	user    *model.User
	raw     string
	source  *model.Session
	client  *model.Client
	binding string
}

// newDeviceFixture 创建所选账号的安全状态，并负责其清理工作
func newDeviceFixture(t *testing.T, app *fiber.App, key *rsa.PublicKey, name string) *deviceFixture {
	t.Helper()
	email := data.StrConcat(security.UID(), "@example.test")
	user := &model.User{ID: security.UUID(), UID: security.UID(), Email: &email, DisplayName: "Device user"}
	deadline := time.Now().UTC().Add(time.Hour)

	if strings.HasPrefix(name, "expired ") {
		deadline = time.Now().UTC().Add(-time.Hour)
	}

	if strings.Contains(name, "temporary password") {
		user.TemporaryPasswordHash = "fixture-hash"
		user.TemporaryPasswordExpiresAt = &deadline
	}

	if strings.Contains(name, "TOTP pause") {
		user.TOTPPausedUntil = &deadline
	}

	// 在插入客户端之前，先绑定原始的浏览器身份验证快照
	raw := security.Token()
	source := &model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, Second: model.FactorTOTP},
		ID:        security.Token(),
		UserID:    user.ID,
		TokenHash: security.Digest(raw),
		CSRF:      security.Token(),
		Audience:  "account",
		Method:    "password",
		MFA:       true,
		AuthTime:  time.Now().UTC().Truncate(time.Microsecond),
		ExpiresAt: time.Now().Add(time.Hour),
	}

	if strings.HasPrefix(name, "support source") {
		deadline = time.Now().UTC().Add(90 * time.Second).Truncate(time.Microsecond)
		user.TemporaryPasswordHash, user.TemporaryPasswordExpiresAt = "support-hash", &deadline
		source.Proof.TemporaryPassword = true
		source.Method, source.SupportStamp, source.ExpiresAt = "temporary-password", auth.SupportStamp(user), deadline
	}

	client := &model.Client{
		ID:                       security.Token(),
		Name:                     "TV fixture",
		Kind:                     "public",
		AllowDeviceAuthorisation: true,
		Redirects:                []string{},
		LogoutRedirects:          []string{},
	}

	for _, v := range []any{user, source, client} {
		if _, e := database.E.Insert(v); e != nil {
			t.Fatal(e)
		}
	}

	t.Cleanup(func() {
		deviceTestExec(t, "DELETE FROM oidc_clients WHERE id=?", client.ID)
		deviceTestExec(t, "DELETE FROM users WHERE id=?", user.ID)
	})

	if name == "single database connection" {
		database.E.DB().DB.SetMaxOpenConns(1)
		t.Cleanup(func() {
			database.E.DB().DB.SetMaxOpenConns(config.Get().Database.MaxOpen)
			database.E.DB().DB.SetMaxIdleConns(config.Get().Database.MaxIdle)
		})
	}

	binding := security.Token()
	return &deviceFixture{app: app, key: key, email: email, user: user, raw: raw, source: source, client: client, binding: binding}
}

// request 验证 HTTP 状态、协议缓存边界以及响应 JSON
func (fixture *deviceFixture) request(t *testing.T, r *http.Request, status int) map[string]any {
	t.Helper()
	res, e := fixture.app.Test(r, fiber.TestConfig{Timeout: 15 * time.Second})

	if e != nil {
		t.Fatal(e)
	}

	defer res.Body.Close()
	body, e := io.ReadAll(res.Body)

	if e != nil {
		t.Fatal(e)
	}

	if res.StatusCode != status {
		t.Fatalf("device response status %d want %d", res.StatusCode, status)
	}

	if strings.HasPrefix(r.URL.Path, "/oauth/") || r.URL.Path == "/device_authorization" {
		if len(res.Cookies()) != 0 || res.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("protocol response leaked cookie or cache authority")
		}
	}

	var d map[string]any

	if e = json.Unmarshal(body, &d); e != nil {
		t.Fatal(e)
	}

	return d
}

// formRequest 构建表单编码的设备协议请求
func (fixture *deviceFixture) formRequest(t *testing.T, path string, v url.Values) *http.Request {
	t.Helper()
	r := httptest.NewRequest("POST", data.StrConcat("http://localhost:8080", path), strings.NewReader(v.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return r
}

// webRequest 将浏览器请求与账号、CSRF 令牌和浏览器 Cookie 绑定
func (fixture *deviceFixture) webRequest(t *testing.T, method, path string, body any) *http.Request {
	t.Helper()
	b, _ := json.Marshal(body)
	r := httptest.NewRequest(method, data.StrConcat("http://localhost:8080/api/v1", path), bytes.NewReader(b))
	r.Header.Set("Origin", "http://localhost:3000")
	r.Header.Set("X-Cerunite-Client", "web")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", fixture.source.CSRF)
	r.AddCookie(&http.Cookie{Name: "cerunite-account", Value: fixture.raw})
	r.AddCookie(&http.Cookie{Name: "cerunite-browser", Value: fixture.binding})
	return r
}

// begin 以原始作用域启动设备授权
func (fixture *deviceFixture) begin(t *testing.T) map[string]any {
	t.Helper()
	return fixture.request(
		t,
		fixture.formRequest(t, "/device_authorization", url.Values{"client_id": {fixture.client.ID}, "scope": {"openid profile email offline_access"}}),
		200,
	)
}

// claim 在规范化呈现后，获取人类可读的代码
func (fixture *deviceFixture) claim(t *testing.T, d map[string]any) string {
	t.Helper()
	envelope := fixture.request(
		t,
		fixture.webRequest(t, "POST", "/device/claim", map[string]string{"user_code": strings.ToLower(strings.ReplaceAll(d["user_code"].(string), "-", " "))}),
		200,
	)
	return envelope["data"].(map[string]any)["request_id"].(string)
}

// decide 提交浏览器批准或拒绝结果
func (fixture *deviceFixture) decide(t *testing.T, id string, accept bool, status int) map[string]any {
	t.Helper()
	return fixture.request(t, fixture.webRequest(t, "POST", data.StrConcat("/device/interaction/", id), map[string]bool{"accept": accept}), status)
}

// pollRequest 构建设备代码令牌请求
func (fixture *deviceFixture) pollRequest(t *testing.T, d map[string]any) *http.Request {
	t.Helper()
	return fixture.formRequest(
		t,
		"/oauth/token",
		url.Values{"grant_type": {deviceTestGrant}, "client_id": {fixture.client.ID}, "device_code": {d["device_code"].(string)}},
	)
}

// ready 提升存储的轮询时钟，以便进行下一次明确的请求
func (fixture *deviceFixture) ready(t *testing.T, d map[string]any) {
	t.Helper()
	deviceTestExec(t, "UPDATE oidc_device_authorisations SET next_poll_at=now()-interval '1 second' WHERE code_hash=?", security.Digest(d["device_code"].(string)))
}

// userinfo 使用带有 bearer 访问令牌检查范围限定的个人资料
func (fixture *deviceFixture) userinfo(t *testing.T, access string, status int) map[string]any {
	t.Helper()
	r := httptest.NewRequest("GET", "http://localhost:8080/userinfo", nil)
	r.Header.Set("Authorization", data.StrConcat("Bearer ", access))
	return fixture.request(t, r, status)
}

// refresh 将设备的刷新令牌与预期状态进行交换
func (fixture *deviceFixture) refresh(t *testing.T, value string, status int) map[string]any {
	t.Helper()
	return fixture.request(
		t,
		fixture.formRequest(t, "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {fixture.client.ID}, "refresh_token": {value}}),
		status,
	)
}

// poll 兑换或查询待处理的设备授权
func (fixture *deviceFixture) poll(t *testing.T, d map[string]any, status int) map[string]any {
	t.Helper()
	return fixture.request(t, fixture.pollRequest(t, d), status)
}

// deviceTestExec 对隔离的数据库应用一种场景写操作
func deviceTestExec(t *testing.T, query string, args ...any) {
	t.Helper()

	if _, e := database.E.Exec(append([]any{query}, args...)...); e != nil {
		t.Fatal(e)
	}
}

// enableDeviceTest 仅更改孤立实例的设备授权策略
func enableDeviceTest(t *testing.T, value bool) {
	t.Helper()
	testutil.ChangeIdentitySettings(t, database.E, func(settings *policy.Settings) {
		settings.DeviceAuthorisationEnabled = value
	})
}

// resetDeviceRate 清除隔离的 Fiber 对等方设备的速率窗口
func resetDeviceRate(t *testing.T) {
	t.Helper()

	for _, k := range []string{"limit:api-ip", "limit:device-create", "limit:device-poll", "limit:device-claim-ip"} {
		if e := cache.R.Del(context.Background(), testutil.Must(cache.Key(k, "0.0.0.0"))).Err(); e != nil {
			t.Fatal(e)
		}
	}
}

// assertDeviceError 验证确切的 OAuth 错误标识符
func assertDeviceError(t *testing.T, d map[string]any, code string) {
	t.Helper()

	if d["error"] != code {
		t.Fatalf("error %v want %s", d, code)
	}
}
