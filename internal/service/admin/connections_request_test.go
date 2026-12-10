package admin

import (
	"bytes"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/service/identity"

	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// call 提交经过验证的管理员请求并检查其状态
func (fixture *platformFixture) call(t *testing.T, method, path string, payload any, expected int) []byte {
	t.Helper()
	return fixture.adminRequest(t, method, data.StrConcat("/mini-programs", path), payload, expected)
}

// adminRequest 向测试数据管理路由提交经过身份验证的请求
func (fixture *platformFixture) adminRequest(t *testing.T, method, path string, payload any, expected int) []byte {
	t.Helper()
	body, _ := json.Marshal(payload)
	r := httptest.NewRequest(method, data.StrConcat("/api/v1/admin", path), bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", fixture.admin.CSRF)
	r.AddCookie(&http.Cookie{Name: "cerunite-account", Value: fixture.accountRaw})
	r.AddCookie(&http.Cookie{Name: "cerunite-admin", Value: fixture.adminRaw})
	response, err := fixture.app.Test(r, fiber.TestConfig{Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(response.Body)
	if response.StatusCode != expected {
		t.Fatalf("%s %s status %d want %d: %s", method, path, response.StatusCode, expected, raw)
	}
	return raw
}

// load 在生命周期操作之后加载持久化的连接
func (fixture *platformFixture) load(t *testing.T, id string) identity.Connection {
	t.Helper()
	var c identity.Connection
	ok, err := fixture.engine.ID(id).Get(&c)
	if err != nil || !ok {
		t.Fatal("connection missing", err)
	}
	return c
}

// start 创建授权意图并检查其平台回调
func (fixture *platformFixture) start(t *testing.T, id, platform string) string {
	t.Helper()
	var r struct {
		URL string `json:"authorization_url"`
	}
	if err := json.Unmarshal(fixture.call(t, "POST", data.StrConcat("/", id, "/authorize"), nil, 200), &r); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(r.URL)
	if err != nil {
		t.Fatal(err)
	}
	if platform == "wechat" {
		u = launchWechatLink(t, fixture.app, u.String())
	}
	if u.Query().Get("redirect_uri") != data.StrConcat("http://localhost:8080/platforms/", platform, "/return") {
		t.Fatal("callback path not bound to platform")
	}
	return u.Query().Get("state")
}

// callback 提交平台回调并检查安全结果重定向
func (fixture *platformFixture) callback(t *testing.T, platform, state, code string, wantSuccess bool) {
	t.Helper()
	field := "app_auth_code"
	if platform == "wechat" {
		field = "auth_code"
	}
	request := httptest.NewRequest("GET", data.StrConcat("/platforms/", platform, "/return?", url.Values{"state": {state}, field: {code}}.Encode()), nil)
	response, err := fixture.app.Test(request, fiber.TestConfig{Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	suffix := "failed"
	if wantSuccess {
		suffix = "received"
	}
	if response.StatusCode != 303 || response.Header.Get("Location") != data.StrConcat("http://localhost:8080/platforms/authorization/", suffix) ||
		response.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("callback did not end safely: %d %s", response.StatusCode, response.Header.Get("Location"))
	}
}

// invokeDirect 验证直接凭据的写入和列表响应
func (fixture *platformFixture) invokeDirect(t *testing.T, path string, payload any, status int) []byte {
	raw, _ := json.Marshal(payload)
	r := httptest.NewRequest("POST", "/api/v1/admin/clients/mini/mini-programs/direct", bytes.NewReader(raw))
	if path != "" {
		r = httptest.NewRequest("GET", "/api/v1/admin/clients/mini/mini-programs", nil)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", fixture.admin.CSRF)
	r.AddCookie(&http.Cookie{Name: "cerunite-account", Value: fixture.accountRaw})
	r.AddCookie(&http.Cookie{Name: "cerunite-admin", Value: fixture.adminRaw})
	res, e := fixture.app.Test(r)
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != status {
		t.Fatalf("direct API status %d want %d: %s", res.StatusCode, status, body)
	}
	return body
}

// launchWechatLink 遵循实例启动页面，并检查出界授权边界
func launchWechatLink(t *testing.T, app *fiber.App, link string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(link)
	if err != nil || parsed.Host != "localhost:8080" || parsed.Path != "/platforms/wechat/launch" {
		t.Fatal("authorisation link bypassed instance launch page", err)
	}
	response, err := app.Test(httptest.NewRequest("GET", link, nil), fiber.TestConfig{Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}

	if response.StatusCode != 200 || response.Header.Get("Referrer-Policy") != "strict-origin-when-cross-origin" ||
		response.Header.Get("Cache-Control") != "no-store" ||
		!strings.Contains(response.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatal("unsafe launch response", response.StatusCode)
	}
	_, rest, ok := strings.Cut(string(raw), `<a href="`)
	target, _, closed := strings.Cut(rest, `"`)
	if !ok || !closed || strings.Contains(string(raw), "noreferrer") {
		t.Fatal("launch page lacks its referring link")
	}
	result, err := url.Parse(html.UnescapeString(target))
	if err != nil || result.Host != "mp.weixin.qq.com" || result.Query().Get("state") != parsed.Query().Get("state") {
		t.Fatal("launch changed platform state", err)
	}
	return result
}
