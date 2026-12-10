package handler

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// impersonationFixture 同时保留管理员会话和绑定的主体票据输入
type impersonationFixture struct {
	app                             *fiber.App
	actor, target                   *model.User
	account, admin, targetSession   *model.Session
	accountRaw, adminRaw, targetRaw string
	secret                          string
	client                          *model.Client
	verifier, challenge, path       string
}

// newImpersonationFixture 创建操作者、会话、应用以及 PKCE 绑定
func newImpersonationFixture(t *testing.T, app *fiber.App, name string) *impersonationFixture {
	t.Helper()
	actorEmail, targetEmail := data.StrConcat(security.UID(), "@example.test"), data.StrConcat(security.UID(), "@example.test")
	actor := &model.User{ID: security.UUID(), UID: security.UID(), Email: &actorEmail, Admin: true, TOTPSecret: "sealed-fixture"}
	target := &model.User{ID: security.UUID(), UID: security.UID(), Email: &targetEmail}
	insertImpersonationRecord(t, actor)
	insertImpersonationRecord(t, target)
	account, accountRaw := newImpersonationSession(t, actor, "account")
	admin, adminRaw := newImpersonationSession(t, actor, "admin")
	targetSession, targetRaw := newImpersonationSession(t, target, "account")
	secret := security.Token()
	client := &model.Client{
		ID:                 security.Token(),
		Name:               "Impersonation fixture",
		Kind:               "public",
		AllowImpersonation: true,
		Redirects:          []string{"https://app.example.test/callback"},
		LogoutRedirects:    []string{},
	}

	if name == "confidential exchange" {
		client.Kind = "confidential"
		client.SecretHash = security.Digest(secret)
	}

	insertImpersonationRecord(t, client)

	// 在场景中的每个请求中，保持相同的凭证密钥和票据目标
	verifier := security.Token()
	digest := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(digest[:])
	path := data.StrConcat("/users/", target.UID, "/impersonations")

	return &impersonationFixture{
		app:           app,
		actor:         actor,
		target:        target,
		account:       account,
		accountRaw:    accountRaw,
		admin:         admin,
		adminRaw:      adminRaw,
		targetSession: targetSession,
		targetRaw:     targetRaw,
		secret:        secret,
		client:        client,
		verifier:      verifier,
		challenge:     challenge,
		path:          path,
	}
}

// request 验证精确的 HTTP 状态，并解码签发方的响应
func (fixture *impersonationFixture) request(t *testing.T, req *http.Request, expected int) (map[string]any, *http.Response) {
	t.Helper()
	res, err := fixture.app.Test(req, fiber.TestConfig{Timeout: 10 * time.Second})

	if err != nil {
		t.Fatal(err)
	}

	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)

	if err != nil {
		t.Fatal(err)
	}

	if res.StatusCode != expected {
		t.Fatalf("%s %s status %d want %d", req.Method, req.URL.Path, res.StatusCode, expected)
	}

	var data map[string]any

	if err = json.Unmarshal(body, &data); err != nil {
		t.Fatalf("invalid JSON response: %v", err)
	}

	return data, res
}

// adminReq 构建一个与浏览器会话相关联的管理员请求
func (fixture *impersonationFixture) adminReq(t *testing.T, method, path string, payload any) *http.Request {
	t.Helper()
	body, _ := json.Marshal(payload)
	r := httptest.NewRequest(method, data.StrConcat("http://localhost:8080/api/v1/admin", path), bytes.NewReader(body))
	r.Header.Set("Origin", "http://localhost:3000")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Cerunite-Client", "web")
	r.Header.Set("X-CSRF-Token", fixture.admin.CSRF)
	r.AddCookie(&http.Cookie{Name: "cerunite-account", Value: fixture.accountRaw})
	r.AddCookie(&http.Cookie{Name: "cerunite-admin", Value: fixture.adminRaw})
	return r
}

// input 为目标应用、作用域、原因和 PKCE 质询提供信息
func (fixture *impersonationFixture) input(t *testing.T) map[string]any {
	t.Helper()
	return map[string]any{
		"client_id":      fixture.client.ID,
		"scopes":         []string{"openid", "profile", "email"},
		"code_challenge": fixture.challenge,
		"reason":         "Support case 123",
	}
}

// mint 创建一张票据，并保留其凭据和公共标识符
func (fixture *impersonationFixture) mint(t *testing.T) (string, string) {
	t.Helper()
	envelope, _ := fixture.request(t, fixture.adminReq(t, "POST", fixture.path, fixture.input(t)), 200)
	data := envelope["data"].(map[string]any)
	ticket := data["impersonation"].(map[string]any)
	return data["subject_token"].(string), ticket["id"].(string)
}

// form 构建标准的令牌交换格式
func (fixture *impersonationFixture) form(t *testing.T, raw string) url.Values {
	t.Helper()
	return url.Values{
		"grant_type":         {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"subject_token_type": {"urn:cerunite:token-type:impersonation_token"},
		"subject_token":      {raw},
		"client_id":          {fixture.client.ID},
		"code_verifier":      {fixture.verifier},
	}
}

// exchangeReq 将 confidential exchanges 翻译为“机密交换”，将 HTTP Basic authentication 翻译为“HTTP 基本认证”
func (fixture *impersonationFixture) exchangeReq(t *testing.T, values url.Values) *http.Request {
	t.Helper()

	if fixture.client.Kind == "confidential" {
		values.Del("client_id")
	}

	r := httptest.NewRequest("POST", "http://localhost:8080/oauth/token", strings.NewReader(values.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	if fixture.client.Kind == "confidential" {
		r.SetBasicAuth(fixture.client.ID, fixture.secret)
	}

	return r
}

// exchange 验证兑换票据时不会签发浏览器 Cookie
func (fixture *impersonationFixture) exchange(t *testing.T, raw string, status int) map[string]any {
	t.Helper()
	data, res := fixture.request(t, fixture.exchangeReq(t, fixture.form(t, raw)), status)

	if len(res.Cookies()) != 0 {
		t.Fatal("exchange issued browser cookie")
	}

	return data
}

// userinfo 验证持有者的令牌个人资料和操作者归属信息
func (fixture *impersonationFixture) userinfo(t *testing.T, access string, expected int) map[string]any {
	t.Helper()
	r := httptest.NewRequest("GET", "http://localhost:8080/userinfo", nil)
	r.Header.Set("Authorization", data.StrConcat("Bearer ", access))
	data, _ := fixture.request(t, r, expected)
	return data
}

// resetImpersonationRate 仅清除孤立的签发方对等方的 API 速率窗口
func resetImpersonationRate(t *testing.T) {
	t.Helper()

	if err := cache.R.Del(context.Background(), testutil.Must(cache.Key("limit:api-ip", "0.0.0.0"))).Err(); err != nil {
		t.Fatal(err)
	}
}

// insertImpersonationRecord 插入一个操作者、会话或应用测试数据
func insertImpersonationRecord(t *testing.T, v any) {
	t.Helper()

	if _, err := database.E.Insert(v); err != nil {
		t.Fatal(err)
	}
}

// execImpersonationMutation 更改孤立的权限或审计状态
func execImpersonationMutation(t *testing.T, query string, args ...any) {
	t.Helper()

	if _, err := database.E.Exec(append([]any{query}, args...)...); err != nil {
		t.Fatal(err)
	}
}

// newImpersonationSession 为选定的操作者创建一次已认证的会话
func newImpersonationSession(t *testing.T, user *model.User, audience string) (*model.Session, string) {
	t.Helper()
	raw := security.Token()
	s := &model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, Second: model.FactorTOTP},
		ID:        security.Token(),
		UserID:    user.ID,
		TokenHash: security.Digest(raw),
		CSRF:      security.Token(),
		Audience:  audience,
		Method:    "password",
		MFA:       true,
		AuthTime:  time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	}
	insertImpersonationRecord(t, s)
	return s, raw
}
