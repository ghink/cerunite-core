package handler

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// administratorLockFixture 为独立资源保留共享的浏览器和机器权限
type administratorLockFixture struct {
	t                                     *testing.T
	machine                               *managementFixture
	console                               *adminUserFixture
	connection, component, client, target string
}

// administratorLockResult 在请求协程中保留实际响应，不会失败
type administratorLockResult struct {
	status int
	body   []byte
	err    error
}

// newAdministratorLockFixture 配置一个真实的微信提供程序，无需调用其外部 API
func newAdministratorLockFixture(t *testing.T) *administratorLockFixture {
	t.Helper()
	base := newBoundaryFixture(t)
	m := newManagementFixture(t, base.app)
	m.id, m.secret = m.create()
	m.token = m.issue(m.id, m.secret)
	f := &administratorLockFixture{t: t, machine: m, component: "wx-lock-fixture"}
	f.console = &adminUserFixture{t: t, app: base.app, actor: m.actor, actorSession: m.session, accountRaw: m.accountRaw, adminRaw: m.adminRaw}
	testutil.Connector(t, "wechat", map[string]any{"component_app_id": f.component}, map[string]string{
		"component_secret": "private-component-secret", "callback_token": "private-callback-token",
		"encoding_aes_key": base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32)),
	})
	mini := &model.Client{ID: data.StrConcat("cu_", security.UID()), Name: "Mini lock fixture", Kind: "public", ApplicationType: "wechat_mini"}
	f.console.insert(mini)
	created := f.console.call("POST", "/mini-programs", map[string]any{
		"platform": "wechat", "client_id": mini.ID, "app_id": "wx-customer-lock", "name": "Lock fixture",
	}, 200)
	f.connection = created["id"].(string)

	if _, err := database.E.Exec("INSERT INTO platform_components(platform,component_app_id) VALUES('wechat',?) ON CONFLICT DO NOTHING", f.component); err != nil {
		t.Fatal(err)
	}

	client := &model.Client{
		ID:        data.StrConcat("cu_", security.UID()),
		Name:      "Independent app",
		Kind:      "public",
		Redirects: []string{"https://app.example.test/callback"},
	}
	email := "independent-lock@example.test"
	user := &model.User{ID: security.UUID(), UID: security.UID(), Email: &email, DisplayName: "Independent account"}
	f.console.insert(client)
	f.console.insert(user)
	f.client, f.target = client.ID, user.UID
	return f
}

// request 通过已注册的 HTTP 边界发送一个普通的浏览器或机器写操作
func (f *administratorLockFixture) request(mode, method, path string, input any) administratorLockResult {
	raw, err := json.Marshal(input)

	if err != nil {
		return administratorLockResult{err: err}
	}

	prefix := "/api/v1/admin"

	if mode == "machine" {
		prefix = "/management/v1"
	}

	request := httptest.NewRequest(method, data.StrConcat("http://localhost:8080", prefix, path), bytes.NewReader(raw))
	request.Header.Set("Content-Type", "application/json")

	if mode == "machine" {
		request.Header.Set("Authorization", data.StrConcat("Bearer ", f.machine.token))
	} else {
		request.Header.Set("Origin", "http://localhost:3000")
		request.Header.Set("X-Cerunite-Client", "web")
		request.Header.Set("X-CSRF-Token", f.machine.session.CSRF)
		request.AddCookie(&http.Cookie{Name: "cerunite-account", Value: f.machine.accountRaw})
		request.AddCookie(&http.Cookie{Name: "cerunite-admin", Value: f.machine.adminRaw})
	}

	response, err := f.console.app.Test(request, fiber.TestConfig{Timeout: 10 * time.Second})

	if err != nil {
		return administratorLockResult{err: err}
	}

	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	return administratorLockResult{status: response.StatusCode, body: body, err: err}
}

// start 发送一个竞争性的写操作，同时不阻塞对其事务锁的观察
func (f *administratorLockFixture) start(mode, method, path string, input any) <-chan administratorLockResult {
	result := make(chan administratorLockResult, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		result <- f.request(mode, method, path, input)
	}()
	f.t.Cleanup(func() {
		select {
		case <-done:
		case <-time.After(11 * time.Second):
			f.t.Error("mutation request did not finish before fixture cleanup")
		}
	})
	return result
}

// await 在限定的独立区间内验证完整性
func (f *administratorLockFixture) await(result <-chan administratorLockResult, expected int) administratorLockResult {
	f.t.Helper()

	select {
	case response := <-result:
		if response.err != nil || expected > 0 && response.status != expected {
			f.t.Fatalf("mutation returned %d, wanted %d (%v)", response.status, expected, response.err)
		}
		return response
	case <-time.After(2 * time.Second):
		f.t.Fatal("unrelated resource mutation waited for a blocked transaction")
		return administratorLockResult{}
	}
}

// verifyProviderIntent 验证一个仅创建了一个有效委托的被阻止请求
func (f *administratorLockFixture) verifyProviderIntent() {
	f.t.Helper()
	var connection identity.Connection

	if found, err := database.E.ID(f.connection).Get(&connection); err != nil || !found || connection.Status != "pending" {
		f.t.Fatal("provider mutation changed the connection unexpectedly", err)
	}

	var count int

	if _, err := database.E.SQL("SELECT count(*) FROM platform_authorisations WHERE connection_id=?", f.connection).Get(&count); err != nil || count != 1 {
		f.t.Fatal("provider intent was not committed exactly once", count, err)
	}
}
