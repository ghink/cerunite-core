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

// adminUserFixture 在原始生命周期中保留控制台操作者和管理账号
type adminUserFixture struct {
	t                    *testing.T
	app                  *fiber.App
	actor                *model.User
	accountRaw, adminRaw string
	actorSession         *model.Session
	stored               model.User
	uid, base            string
	locale               string
	first, second        *model.Session
	client               *model.Client
}

// newAdminUserFixture 创建原始的控制台操作者以及两个受众会话
func newAdminUserFixture(t *testing.T, app *fiber.App) *adminUserFixture {
	t.Helper()
	fixture := &adminUserFixture{t: t, app: app}
	email := "console-admin@example.test"
	actor := &model.User{ID: security.UUID(), UID: security.UID(), Email: &email, Admin: true, TOTPSecret: "sealed-test-fixture"}
	fixture.insert(actor)
	accountRaw, adminRaw := security.Token(), security.Token()
	actorSession := &model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, Second: model.FactorTOTP},
		ID:        security.Token(),
		UserID:    actor.ID,
		TokenHash: security.Digest(adminRaw),
		CSRF:      security.Token(),
		Audience:  "admin",
		MFA:       true,
		AuthTime:  time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	}

	fixture.insert(actorSession)
	fixture.insert(
		&model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, Second: model.FactorTOTP},
			ID:        security.Token(),
			UserID:    actor.ID,
			TokenHash: security.Digest(accountRaw),
			CSRF:      security.Token(),
			Audience:  "account",
			MFA:       true,
			AuthTime:  time.Now(),
			ExpiresAt: time.Now().Add(time.Hour),
		},
	)
	fixture.actor, fixture.accountRaw, fixture.adminRaw, fixture.actorSession = actor, accountRaw, adminRaw, actorSession
	return fixture
}

// insert 插入一个隔离的用户、验证因素、应用或会话测试数据
func (fixture *adminUserFixture) insert(value any) {
	t := fixture.t
	t.Helper()

	if _, err := database.E.Insert(value); err != nil {
		t.Fatal(err)
	}
}

// send 验证控制台请求状态，并解码返回的公共数据
func (fixture *adminUserFixture) send(method, path string, payload any, csrf string, expected int) map[string]any {
	fixture.t.Helper()
	data, _ := fixture.exchange(method, path, payload, csrf, expected)["data"].(map[string]any)
	return data
}

// envelope 使用操作者会话的 CSRF 令牌发送控制台请求，并返回整个响应体
func (fixture *adminUserFixture) envelope(method, path string, payload any, expected int) map[string]any {
	fixture.t.Helper()
	return fixture.exchange(method, path, payload, fixture.actorSession.CSRF, expected)
}

// exchange 检查控制台请求状态并解码完整的响应包
func (fixture *adminUserFixture) exchange(method, path string, payload any, csrf string, expected int) map[string]any {
	t := fixture.t
	t.Helper()
	encoded, _ := json.Marshal(payload)
	req := httptest.NewRequest(method, data.StrConcat("http://localhost:8080/api/v1/admin", path), bytes.NewReader(encoded))
	req.Header.Set("Origin", "http://localhost:3000")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Cerunite-Client", "web")
	req.Header.Set("X-CSRF-Token", csrf)
	if fixture.locale != "" {
		req.Header.Set("Accept-Language", fixture.locale)
	}
	req.AddCookie(&http.Cookie{Name: "cerunite-account", Value: fixture.accountRaw})
	req.AddCookie(&http.Cookie{Name: "cerunite-admin", Value: fixture.adminRaw})
	resp, err := fixture.app.Test(req, fiber.TestConfig{Timeout: 10 * time.Second})

	if err != nil {
		t.Fatal(err)
	}

	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != expected {
		t.Fatalf("%s %s got %d, want %d: %s", method, path, resp.StatusCode, expected, raw)
	}

	var envelope map[string]any

	if err = json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}

	return envelope
}

// call 使用操作者会话的 CSRF 令牌发送控制台请求
func (fixture *adminUserFixture) call(method, path string, payload any, expected int) map[string]any {
	t := fixture.t
	t.Helper()
	return fixture.send(method, path, payload, fixture.actorSession.CSRF, expected)
}

// targetSession 为当前管理的账号创建一个单独的普通会话
func (fixture *adminUserFixture) targetSession() *model.Session {
	t := fixture.t
	t.Helper()
	s := &model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPassword},
		ID:        security.Token(),
		UserID:    fixture.stored.ID,
		TokenHash: security.Digest(security.Token()),
		CSRF:      "private-csrf",
		Audience:  "account",
		AuthTime:  time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
		UserAgent: "Test browser",
		IP:        "192.0.2.1",
	}
	fixture.insert(s)
	return s
}

// seedToken 将应用令牌绑定到选定的管理账号会话
func (fixture *adminUserFixture) seedToken(id, sessionID string) {
	t := fixture.t
	t.Helper()

	if _, err := database.E.Exec(
		"INSERT INTO oidc_tokens(id,subject,client_id,family,data,expires_at,session_id) VALUES(?,?,?,?,?,?,?)",
		id,
		fixture.stored.UID,
		fixture.client.ID,
		id,
		"{}",
		time.Now().Add(time.Hour),
		sessionID,
	); err != nil {
		t.Fatal(err)
	}
}
