package handler

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// managementFixture 在整个能力生命周期中保留控制台权限和机器凭据
type managementFixture struct {
	t                                   *testing.T
	app                                 *fiber.App
	actor                               *model.User
	accountRaw, adminRaw                string
	session                             *model.Session
	id, secret, token, uid, clientID    string
	secondID, secondSecret, secondToken string
}

// newManagementFixture 创建原始管理员和通过通行密钥认证的受众
func newManagementFixture(t *testing.T, app *fiber.App) *managementFixture {
	t.Helper()
	fixture := &managementFixture{t: t, app: app}
	email := "management-admin@example.test"
	actor := &model.User{ID: security.UUID(), UID: security.UID(), Email: &email, Admin: true}
	fixture.insert(actor)

	accountRaw, adminRaw := security.Token(), security.Token()
	session := &model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPasskey, UserVerified: true},
		ID:        security.Token(),
		UserID:    actor.ID,
		TokenHash: security.Digest(adminRaw),
		CSRF:      security.Token(),
		Audience:  "admin",
		Method:    "passkey",
		MFA:       true,
		AuthTime:  time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	}
	fixture.insert(session)

	// 保留受众账号以及提升的管理员会话
	fixture.insert(
		&model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPasskey, UserVerified: true},
			ID:        security.Token(),
			UserID:    actor.ID,
			TokenHash: security.Digest(accountRaw),
			CSRF:      security.Token(),
			Audience:  "account",
			Method:    "passkey",
			MFA:       true,
			AuthTime:  time.Now(),
			ExpiresAt: time.Now().Add(time.Hour),
		},
	)
	fixture.actor, fixture.accountRaw, fixture.adminRaw, fixture.session = actor, accountRaw, adminRaw, session
	return fixture
}

// insert 插入一个独立的管理员或浏览器会话
func (fixture *managementFixture) insert(v any) {
	t := fixture.t
	t.Helper()

	if _, e := database.E.Insert(v); e != nil {
		t.Fatal(e)
	}
}

// exec 执行测试数据设置或审计失败相关的 SQL 语句
func (fixture *managementFixture) exec(q string, args ...any) {
	t := fixture.t
	t.Helper()

	if _, e := database.E.Exec(append([]any{q}, args...)...); e != nil {
		t.Fatal(e)
	}
}

// send 检查机器和浏览器对完全指定请求的响应边界
func (fixture *managementFixture) send(
	method, path string, payload any, token string, web bool,
	basicID, basicSecret string, change func(*http.Request), want int,
) any {
	t := fixture.t
	t.Helper()
	var body io.Reader

	if values, ok := payload.(url.Values); ok {
		body = strings.NewReader(values.Encode())
	} else if payload != nil {
		raw, e := json.Marshal(payload)

		if e != nil {
			t.Fatal(e)
		}

		body = bytes.NewReader(raw)
	}

	// 在调用响应边界之前，应用选定的凭据传输方式
	req := httptest.NewRequest(method, data.StrConcat("http://localhost:8080", path), body)

	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	if _, ok := payload.(url.Values); ok {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}

	if token != "" {
		req.Header.Set("Authorization", data.StrConcat("Bearer ", token))
	}

	if basicID != "" {
		req.SetBasicAuth(url.QueryEscape(basicID), url.QueryEscape(basicSecret))
	}

	if web {
		req.Header.Set("Origin", "http://localhost:3000")
		req.Header.Set("X-Cerunite-Client", "web")
		req.Header.Set("X-CSRF-Token", fixture.session.CSRF)
		req.AddCookie(&http.Cookie{Name: "cerunite-account", Value: fixture.accountRaw})
		req.AddCookie(&http.Cookie{Name: "cerunite-admin", Value: fixture.adminRaw})
	}

	if change != nil {
		change(req)
	}

	res, e := fixture.app.Test(req, fiber.TestConfig{Timeout: 10 * time.Second})

	if e != nil {
		t.Fatal(e)
	}

	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)

	if res.StatusCode != want {
		t.Fatalf("%s %s: %d want %d: %s", method, path, res.StatusCode, want, raw)
	}

	if res.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("cacheable management response")
	}

	if strings.HasPrefix(path, "/management/") && (len(res.Cookies()) != 0 || res.Header.Get("Access-Control-Allow-Origin") != "") {
		t.Fatal("machine API used browser authority")
	}

	if want >= 400 && (bytes.Contains(raw, []byte(basicSecret)) && basicSecret != "" || bytes.Contains(raw, []byte(token)) && token != "") {
		t.Fatal("failure leaked credentials")
	}

	if res.StatusCode == 204 || !strings.Contains(res.Header.Get("Content-Type"), "application/json") {
		return nil
	}

	var value any

	if e = json.Unmarshal(raw, &value); e != nil {
		t.Fatal(e)
	}

	if web && want < 300 {
		return value.(map[string]any)["data"]
	}

	return value
}

// browser 调用控制台管理凭据资源
func (fixture *managementFixture) browser(method, path string, payload any, want int) map[string]any {
	t := fixture.t
	t.Helper()
	v := fixture.send(method, data.StrConcat("/api/v1/admin/management-credentials", path), payload, "", true, "", "", nil, want)

	if v == nil {
		return nil
	}

	return v.(map[string]any)
}

// api 使用选定的承载方式调用机器管理资源
func (fixture *managementFixture) api(method, path string, payload any, token string, want int) any {
	t := fixture.t
	t.Helper()
	return fixture.send(method, data.StrConcat("/management/v1", path), payload, token, false, "", "", nil, want)
}

// create 创建一个具有原始生命周期和名称的机器凭据
func (fixture *managementFixture) create() (string, string) {
	t := fixture.t
	t.Helper()
	v := fixture.browser("POST", "", map[string]any{"name": "Worker", "expires_in_days": 90}, 201)
	return v["credential"].(map[string]any)["client_id"].(string), v["client_secret"].(string)
}

// issue 验证凭据的短寿命管理令牌契约
func (fixture *managementFixture) issue(id, secret string) string {
	t := fixture.t
	t.Helper()
	v := fixture.send("POST", "/management/token", url.Values{"grant_type": {"client_credentials"}}, "", false, id, secret, nil, 200).(map[string]any)

	if v["expires_in"] != float64(300) || v["scope"] != "management" || v["refresh_token"] != nil || v["id_token"] != nil {
		t.Fatal("management token contract")
	}

	return v["access_token"].(string)
}

// fail 安装一个目标审计触发器，强制业务事务回滚
func (fixture *managementFixture) fail(event string) {
	t := fixture.t
	t.Helper()
	fixture.exec("DROP TRIGGER IF EXISTS management_audit_failure ON audits; DROP FUNCTION IF EXISTS management_audit_failure()")
	fixture.exec(`CREATE FUNCTION management_audit_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test audit failure'; END; $$`)
	fixture.exec(
		data.StrConcat(
			"CREATE TRIGGER management_audit_failure BEFORE INSERT ON audits FOR EACH ROW WHEN (NEW.event='", event,
			"') EXECUTE FUNCTION management_audit_failure()",
		),
	)
}

// clear 移除目标管理审计失败触发条件
func (fixture *managementFixture) clear() {
	t := fixture.t
	t.Helper()
	fixture.exec("DROP TRIGGER IF EXISTS management_audit_failure ON audits; DROP FUNCTION IF EXISTS management_audit_failure()")
}
