package handler

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/media"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// connectorFixture 保留浏览器权限和原始头像生命周期状态
type connectorFixture struct {
	t                              *testing.T
	app                            *fiber.App
	directory                      string
	actor, ordinary                *model.User
	account, admin                 *model.Session
	accountRaw, adminRaw, otherRaw string
	localID, url                   string
	input                          bytes.Buffer
	uploaded                       struct {
		// Data 包含上传的账号头像位置
		Data struct {
			// AvatarURL 在存储变更中定位已检查的图片
			AvatarURL string `json:"avatar_url"`
		}
	}
}

// newConnectorFixture 准备独立的媒体存储，并服务于管理员受众
func newConnectorFixture(t *testing.T, app *fiber.App) *connectorFixture {
	t.Helper()
	directory := t.TempDir()
	previous := config.Get().Media.Directory
	config.Get().Media.Directory = directory
	t.Cleanup(func() { config.Get().Media.Directory = previous })

	if e := media.Init(); e != nil {
		t.Fatal(e)
	}

	actorEmail, otherEmail := "connector-admin@example.test", "connector-user@example.test"
	actor := &model.User{Email: &actorEmail, ID: security.UUID(), UID: security.UID(), DisplayName: "Connector test", Admin: true, TOTPSecret: "fixture"}

	if _, e := database.E.Insert(actor); e != nil {
		t.Fatal(e)
	}

	t.Cleanup(func() { database.E.ID(actor.ID).Delete(new(model.User)) })
	ordinary := &model.User{Email: &otherEmail, ID: security.UUID(), UID: security.UID(), DisplayName: "Ordinary"}

	if _, e := database.E.Insert(ordinary); e != nil {
		t.Fatal(e)
	}

	t.Cleanup(func() { database.E.ID(ordinary.ID).Delete(new(model.User)) })

	// 将管理员和普通浏览器受众分开
	accountRaw, adminRaw, otherRaw := security.Token(), security.Token(), security.Token()
	account := &model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, Second: model.FactorTOTP},
		ID:        security.Token(),
		UserID:    actor.ID,
		TokenHash: security.Digest(accountRaw),
		CSRF:      security.Token(),
		Audience:  "account",
		MFA:       true,
		AuthTime:  time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	}

	admin := &model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, Second: model.FactorTOTP},
		ID:        security.Token(),
		UserID:    actor.ID,
		TokenHash: security.Digest(adminRaw),
		CSRF:      security.Token(),
		Audience:  "admin",
		MFA:       true,
		AuthTime:  time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	}

	other := &model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPassword},
		ID:        security.Token(),
		UserID:    ordinary.ID,
		TokenHash: security.Digest(otherRaw),
		CSRF:      security.Token(),
		Audience:  "account",
		AuthTime:  time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	}

	for _, s := range []*model.Session{account, admin, other} {
		if _, e := database.E.Insert(s); e != nil {
			t.Fatal(e)
		}
	}

	return &connectorFixture{
		t:          t,
		app:        app,
		directory:  directory,
		actor:      actor,
		ordinary:   ordinary,
		account:    account,
		admin:      admin,
		accountRaw: accountRaw,
		adminRaw:   adminRaw,
		otherRaw:   otherRaw,
	}
}

// call 发送经过认证的 JSON 或图像请求，并检查其确切状态
func (fixture *connectorFixture) call(method, path string, payload any, binary bool, csrf, accountCookie, adminCookie string, want int) []byte {
	t := fixture.t
	t.Helper()
	var raw []byte

	if binary {
		raw = payload.([]byte)
	} else if payload != nil {
		raw, _ = json.Marshal(payload)
	}

	// 应用浏览器来源、受众 Cookie 以及选定的载荷格式
	req := httptest.NewRequest(method, data.StrConcat("http://localhost:8080", path), bytes.NewReader(raw))
	req.Header.Set("Origin", "http://localhost:3000")
	req.Header.Set("X-Cerunite-Client", "web")
	req.Header.Set("X-CSRF-Token", csrf)
	req.Header.Set("Content-Type", "application/json")

	if binary {
		req.Header.Set("Content-Type", "application/octet-stream")
	}

	if accountCookie != "" {
		req.AddCookie(&http.Cookie{Name: "cerunite-account", Value: accountCookie})
	}

	if adminCookie != "" {
		req.AddCookie(&http.Cookie{Name: "cerunite-admin", Value: adminCookie})
	}

	res, e := fixture.app.Test(req, fiber.TestConfig{Timeout: 15 * time.Second})

	if e != nil {
		t.Fatal(e)
	}

	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)

	if res.StatusCode != want {
		t.Fatalf("%s %s: status %d want %d: %s", method, path, res.StatusCode, want, body)
	}

	return body
}

// ad 在需要时，以当前设置版本发送管理员请求
func (fixture *connectorFixture) ad(method, path string, v any, want int) map[string]any {
	t := fixture.t
	t.Helper()

	if method == "PATCH" && path == "/settings" {
		var current struct{ Data map[string]any }
		json.Unmarshal(fixture.call("GET", "/api/v1/admin/settings", nil, false, fixture.admin.CSRF, fixture.accountRaw, fixture.adminRaw, 200), &current)
		fields := v.(map[string]any)
		delete(fields, "revision")
		fields["expected_revision"] = current.Data["revision"]
	}

	raw := fixture.call(method, data.StrConcat("/api/v1/admin", path), v, false, fixture.admin.CSRF, fixture.accountRaw, fixture.adminRaw, want)
	var envelope struct{ Data map[string]any }
	_ = json.Unmarshal(raw, &envelope)
	return envelope.Data
}
