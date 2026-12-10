package handler

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// personalFixture 保留账号、浏览器会话和不断更换的个人信息凭据
type personalFixture struct {
	t                *testing.T
	app              *fiber.App
	u, other         *model.User
	raw              string
	session, foreign *model.Session
	id, pat, target  string
}

// newPersonalFixture 创建所有者、外部账号及其原始的浏览器会话
func newPersonalFixture(t *testing.T, app *fiber.App) *personalFixture {
	t.Helper()
	fixture := &personalFixture{t: t, app: app}
	email, foreignEmail := "personal@example.test", "foreign-personal@example.test"
	u := &model.User{ID: security.UUID(), UID: security.UID(), Email: &email, CustomData: map[string]any{"private": "DO_NOT_RELEASE"}}
	other := &model.User{ID: security.UUID(), UID: security.UID(), Email: &foreignEmail}
	fixture.insert(u)
	fixture.insert(other)

	raw := security.Token()
	session := &model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPassword},
		ID:        security.Token(),
		UserID:    u.ID,
		TokenHash: security.Digest(raw),
		CSRF:      security.Token(),
		Audience:  "account",
		Method:    "password",
		AuthTime:  time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	}
	fixture.insert(session)

	foreign := &model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPassword},
		ID:        security.Token(),
		UserID:    other.ID,
		TokenHash: security.Digest(security.Token()),
		CSRF:      security.Token(),
		Audience:  "account",
		Method:    "password",
		AuthTime:  time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	}
	fixture.insert(foreign)
	fixture.u, fixture.other, fixture.raw, fixture.session, fixture.foreign = u, other, raw, session, foreign
	return fixture
}

// insert 创建一个独立的账号、应用或会话
func (fixture *personalFixture) insert(v any) {
	t := fixture.t
	t.Helper()

	if _, e := database.E.Insert(v); e != nil {
		t.Fatal(e)
	}
}

// exec 执行测试数据设置或针对审计失败的 SQL 语句
func (fixture *personalFixture) exec(q string, args ...any) {
	t := fixture.t
	t.Helper()

	if _, e := database.E.Exec(append([]any{q}, args...)...); e != nil {
		t.Fatal(e)
	}
}

// send 验证浏览器和私人应用程序接口响应，同时不暴露私人账号字段
func (fixture *personalFixture) send(
	method, path string, payload any, bearer string, web bool,
	change func(*http.Request), expected int,
) map[string]any {
	t := fixture.t
	t.Helper()
	var body io.Reader

	if payload != nil {
		encoded, e := json.Marshal(payload)

		if e != nil {
			t.Fatal(e)
		}

		body = bytes.NewReader(encoded)
	}

	// 保留浏览器 Cookie 和个人身份凭证作为独立的权限来源
	req := httptest.NewRequest(method, data.StrConcat("http://localhost:8080", path), body)

	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	if bearer != "" {
		req.Header.Set("Authorization", data.StrConcat("Bearer ", bearer))
	}

	if web {
		req.Header.Set("Origin", "http://localhost:3000")
		req.Header.Set("X-Cerunite-Client", "web")
		req.Header.Set("X-CSRF-Token", fixture.session.CSRF)
		req.AddCookie(&http.Cookie{Name: "cerunite-account", Value: fixture.raw})
	}

	if change != nil {
		change(req)
	}

	res, e := fixture.app.Test(req, fiber.TestConfig{Timeout: 10 * time.Second})

	if e != nil {
		t.Fatal(e)
	}

	defer res.Body.Close()
	data, _ := io.ReadAll(res.Body)

	if res.StatusCode != expected {
		t.Fatalf("%s %s: status %d want %d: %s", method, path, res.StatusCode, expected, data)
	}

	if res.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("cacheable personal response")
	}

	if !web && (len(res.Cookies()) != 0 || res.Header.Get("Access-Control-Allow-Origin") != "") {
		t.Fatal("personal API participated in browser auth")
	}

	if bytes.Contains(data, []byte("DO_NOT_RELEASE")) {
		t.Fatal("private fields leaked")
	}

	var value map[string]any

	if e = json.Unmarshal(data, &value); e != nil {
		t.Fatal(e)
	}

	if web && expected < 300 {
		if value["code"] != float64(res.StatusCode) {
			t.Fatal("browser API success code did not match the HTTP status")
		}
		value = value["data"].(map[string]any)
	}

	return value
}

// browser 调用浏览器，使用原始会话访问个人凭据资源
func (fixture *personalFixture) browser(method, path string, payload any, expected int) map[string]any {
	t := fixture.t
	t.Helper()
	return fixture.send(method, data.StrConcat("/api/v1/account/personal-tokens", path), payload, "", true, nil, expected)
}

// api 使用选定的 bearer 调用个人 API 资源
func (fixture *personalFixture) api(method, path, bearer string, expected int) map[string]any {
	t := fixture.t
	t.Helper()
	return fixture.send(method, data.StrConcat("/personal/v1", path), nil, bearer, false, nil, expected)
}

// create 创建具有原始有效期的命名个人令牌
func (fixture *personalFixture) create() (string, string) {
	t := fixture.t
	t.Helper()
	v := fixture.browser("POST", "", map[string]any{"name": "Local script", "expires_in_days": 30}, 201)
	return v["credential"].(map[string]any)["id"].(string), v["token"].(string)
}

// fail 为原子性检查安装一个针对性的审计失败记录
func (fixture *personalFixture) fail(event string) {
	t := fixture.t
	t.Helper()
	fixture.exec("DROP TRIGGER IF EXISTS personal_audit_failure ON audits; DROP FUNCTION IF EXISTS personal_audit_failure()")
	fixture.exec(`CREATE FUNCTION personal_audit_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test audit failure'; END; $$`)
	fixture.exec(
		data.StrConcat(
			"CREATE TRIGGER personal_audit_failure BEFORE INSERT ON audits FOR EACH ROW WHEN (NEW.event='", event,
			"') EXECUTE FUNCTION personal_audit_failure()",
		),
	)
}

// clear 移除个人令牌审计失败触发条件
func (fixture *personalFixture) clear() {
	t := fixture.t
	t.Helper()
	fixture.exec("DROP TRIGGER IF EXISTS personal_audit_failure ON audits; DROP FUNCTION IF EXISTS personal_audit_failure()")
}
