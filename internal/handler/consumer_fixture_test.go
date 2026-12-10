package handler

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// consumerFixture 在原始消费者生命周期中保留浏览器、策略和投递状态
type consumerFixture struct {
	t                            *testing.T
	app                          *fiber.App
	ctx                          context.Context
	email                        string
	actor                        *model.User
	accountSession, adminSession *model.Session
	adminCookies                 []*http.Cookie
	uid                          string
	u                            model.User
	browser                      *http.Cookie
	loginCookies                 []*http.Cookie
	userCSRF                     string
	payload                      map[string]any
	hookCalls                    int
	hookSecret, endpointID       string
}

// newConsumerFixture 创建控制台操作者以及两个受保护的受众
func newConsumerFixture(t *testing.T, app *fiber.App) *consumerFixture {
	t.Helper()
	fixture := &consumerFixture{t: t, app: app, ctx: context.Background()}
	email := "consumer-admin@example.test"
	actor := &model.User{ID: security.UUID(), UID: security.UID(), Email: &email, Admin: true, TOTPSecret: "fixture"}
	fixture.insert(actor)
	t.Cleanup(func() { database.E.ID(actor.ID).Delete(new(model.User)) })
	accountRaw, adminRaw := security.Token(), security.Token()
	accountSession := &model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, Second: model.FactorTOTP},
		ID:        security.Token(),
		UserID:    actor.ID,
		TokenHash: security.Digest(accountRaw),
		CSRF:      security.Token(),
		Audience:  "account",
		MFA:       true,
		AuthTime:  time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	}

	// 将管理请求绑定到一个独立的、提升的受众群体
	adminSession := &model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, Second: model.FactorTOTP},
		ID:        security.Token(),
		UserID:    actor.ID,
		TokenHash: security.Digest(adminRaw),
		CSRF:      security.Token(),
		Audience:  "admin",
		MFA:       true,
		AuthTime:  time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	}
	fixture.insert(accountSession)
	fixture.insert(adminSession)
	adminCookies := []*http.Cookie{{Name: "cerunite-account", Value: accountRaw}, {Name: "cerunite-admin", Value: adminRaw}}
	fixture.email, fixture.actor, fixture.accountSession, fixture.adminSession, fixture.adminCookies = email, actor, accountSession, adminSession, adminCookies
	return fixture
}

// insert 插入一个独立的消费者、验证因素或审计测试数据
func (fixture *consumerFixture) insert(v any) {
	t := fixture.t
	t.Helper()

	if _, e := database.E.Insert(v); e != nil {
		t.Fatal(e)
	}
}

// send 在保留请求身份和返回的 Cookie 的同时，检查浏览器 API 的状态
func (fixture *consumerFixture) send(
	method, path string, payload any, cookies []*http.Cookie, csrf string, expected int, languages ...string,
) (map[string]any, []*http.Cookie, []byte) {
	t := fixture.t
	t.Helper()
	var raw []byte
	if payload != nil {
		var err error
		raw, err = json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
	}

	// 为编码的请求附加浏览器来源、会话和审计元数据
	req := httptest.NewRequest(method, data.StrConcat("http://localhost:8080/api/v1", path), bytes.NewReader(raw))
	req.Header.Set("Origin", "http://localhost:3000")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Cerunite-Client", "web")
	req.Header.Set("X-CSRF-Token", csrf)
	req.Header.Set("User-Agent", "Consumer integration browser")
	req.Header.Set("X-Request-ID", "consumer-security-test")
	if len(languages) > 0 {
		req.Header.Set("Accept-Language", languages[0])
	}

	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}

	resp, e := fixture.app.Test(req, fiber.TestConfig{Timeout: 10 * time.Second})

	if e != nil {
		t.Fatal(e)
	}

	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != expected {
		t.Fatalf("%s %s got %d want %d: %s", method, path, resp.StatusCode, expected, body)
	}

	var envelope struct {
		Data map[string]any `json:"data"`
	}
	_ = json.Unmarshal(body, &envelope)
	return envelope.Data, resp.Cookies(), body
}

// admin 在每次受保护的管理员请求之前，刷新设置修订版本
func (fixture *consumerFixture) admin(method, path string, payload any, status int) map[string]any {
	t := fixture.t
	t.Helper()

	if method == "PATCH" && path == "/settings" {
		current, _, _ := fixture.send("GET", "/admin/settings", nil, fixture.adminCookies, fixture.adminSession.CSRF, 200)
		fields := payload.(map[string]any)
		delete(fields, "revision")
		fields["expected_revision"] = current["revision"]
	}

	data, _, _ := fixture.send(method, data.StrConcat("/admin", path), payload, fixture.adminCookies, fixture.adminSession.CSRF, status)
	return data
}

// receiveWebhook 验证已签名的网络钩子信封，仅对第一次投递失败进行处理
func (fixture *consumerFixture) receiveWebhook(w http.ResponseWriter, r *http.Request) {
	t := fixture.t
	t.Helper()
	body, _ := io.ReadAll(r.Body)
	mac := hmac.New(sha256.New, []byte(fixture.hookSecret))
	mac.Write([]byte(strings.Join([]string{r.Header.Get("X-Cerunite-Timestamp"), r.Header.Get("X-Cerunite-Event-ID"), string(body)}, ".")))

	if r.Header.Get("X-Cerunite-Signature") != data.StrConcat("sha256=", hex.EncodeToString(mac.Sum(nil))) {
		t.Error("invalid webhook signature")
	}

	fixture.hookCalls++

	if fixture.hookCalls == 1 {
		w.WriteHeader(503)
		return
	}

	w.WriteHeader(204)
}

// prepareWebhook 保持一个订阅的本地端点活跃，直到所有消费者场景完成
func (fixture *consumerFixture) prepareWebhook() {
	t := fixture.t
	t.Helper()
	hook := httptest.NewServer(http.HandlerFunc(fixture.receiveWebhook))
	t.Cleanup(hook.Close)
	fixture.hookSecret = "integration-hook-secret"
	endpoint := fixture.admin(
		"POST",
		"/connectors",
		map[string]any{
			"kind":          "webhook",
			"name":          "Integration",
			"configuration": map[string]any{"endpoint": hook.URL, "events": []string{"auth.register"}},
			"secrets":       map[string]string{"signing_secret": fixture.hookSecret},
			"enabled":       true,
		},
		200,
	)
	// 仅允许订阅 auth、account、admin 和 oidc 事件，此处使用其中一个普通事件
	_ = endpoint

	fixture.endpointID = endpoint["id"].(string)
	t.Cleanup(func() { database.E.Exec("DELETE FROM connectors WHERE id=?", fixture.endpointID) })
}
