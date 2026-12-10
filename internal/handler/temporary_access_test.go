package handler

import (
	"bytes"
	"encoding/json"
	"fmt"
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
	"github.com/pquerna/otp/totp"
	"go.gh.ink/toolbox/data"
)

// testTemporaryUserAccess 验证临时密码和隔离签发方中的 TOTP 暂停边界
func testTemporaryUserAccess(t *testing.T, app *fiber.App, console func(string, string, any, int) map[string]any, actorUID string) {
	fixture := newTemporaryAccessFixture(t, app, console)
	fixture.verifyProvisioning(t, actorUID)
	fixture.verifyPasswordSessions(t)
	fixture.verifyTOTP(t)
	fixture.verifyDeactivation(t)
}

// verifyDeactivation 检查未处理的支持更改无法在账号禁用和重新启用循环中存活
func (fixture *temporaryAccessFixture) verifyDeactivation(t *testing.T) {
	t.Helper()
	fixture.console("POST", data.StrConcat(fixture.base, "/temporary-password"), fixture.payload, 200)
	fixture.console("POST", data.StrConcat(fixture.base, "/totp-pause"), map[string]any{"duration_minutes": 15}, 200)
	before := fixture.read(t)
	if before.TemporaryPasswordHash == "" || before.TemporaryPasswordExpiresAt == nil || before.TOTPPausedUntil == nil {
		t.Fatal("support access fixture is incomplete")
	}

	fixture.console("PATCH", fixture.base, map[string]any{"disabled": true}, 200)
	after := fixture.read(t)
	if !after.Disabled || after.TemporaryPasswordHash != "" || after.TemporaryPasswordExpiresAt != nil ||
		after.TOTPPausedUntil != nil || after.TOTPSecret != before.TOTPSecret {
		t.Fatal("deactivation retained temporary authority or removed the permanent factor")
	}
	fixture.console("PATCH", fixture.base, map[string]any{"disabled": false}, 200)
	enabled := fixture.read(t)
	if enabled.Disabled || enabled.TemporaryPasswordHash != "" || enabled.TOTPPausedUntil != nil {
		t.Fatal("reactivation restored expired support access")
	}
}

// temporaryAccessFixture 保留凭据、原始账号和浏览器 CSRF 状态
type temporaryAccessFixture struct {
	app                                    *fiber.App
	console                                func(string, string, any, int) map[string]any
	original, temporary, hash, email, base string
	u, stored                              *model.User
	payload                                map[string]any
	csrfToken                              string
}

// newTemporaryAccessFixture 创建原始密码账号并支持凭据输入
func newTemporaryAccessFixture(t *testing.T, app *fiber.App, console func(string, string, any, int) map[string]any) *temporaryAccessFixture {
	t.Helper()
	original, temporary := "Original-password-2026!", "Temporary-password-2026!"
	hash, err := security.HashPassword(original)

	if err != nil {
		t.Fatal(err)
	}

	email := data.StrConcat("temporary-", security.UID(), "@example.test")
	u := &model.User{ID: security.UUID(), UID: security.UID(), Email: &email, PasswordHash: hash}

	if _, err = database.E.Insert(u); err != nil {
		t.Fatal(err)
	}

	base := data.StrConcat("/users/", u.UID)
	payload := map[string]any{"password": temporary, "duration_minutes": 60}
	return &temporaryAccessFixture{
		app:       app,
		console:   console,
		original:  original,
		temporary: temporary,
		hash:      hash,
		email:     email,
		base:      base,
		u:         u,
		payload:   payload,
	}
}

// verifyProvisioning 该代码支持凭据验证、哈希处理以及隐去控制台响应内容
func (fixture *temporaryAccessFixture) verifyProvisioning(t *testing.T, actorUID string) {
	t.Helper()
	fixture.console("POST", data.StrConcat("/users/", actorUID, "/temporary-password"), fixture.payload, 409)
	fixture.console("POST", data.StrConcat(fixture.base, "/temporary-password"), map[string]any{"password": "short", "duration_minutes": 60}, 400)
	fixture.console("POST", data.StrConcat(fixture.base, "/temporary-password"), map[string]any{"password": fixture.temporary, "duration_minutes": 1441}, 400)
	fixture.console("POST", data.StrConcat(fixture.base, "/totp-pause"), map[string]any{"duration_minutes": 60}, 409)
	fixture.console("POST", data.StrConcat(fixture.base, "/temporary-password"), fixture.payload, 200)
	fixture.stored = fixture.read(t)

	if fixture.stored.PasswordHash != fixture.hash || !security.VerifyPassword(
		fixture.stored.TemporaryPasswordHash,
		fixture.temporary,
	) || fixture.stored.TemporaryPasswordHash == fixture.temporary {
		t.Fatal("original overwritten or temporary credential not hashed")
	}

	view := fixture.console("GET", fixture.base, nil, 200)

	if strings.Contains(fmt.Sprint(view), fixture.temporary) || strings.Contains(fmt.Sprint(view), fixture.stored.TemporaryPasswordHash) {
		t.Fatal("credential leaked in detail")
	}
}

// read 从隔离的数据库中重新加载账号安全状态
func (fixture *temporaryAccessFixture) read(t *testing.T) *model.User {
	t.Helper()
	var user model.User

	if ok, e := database.E.ID(fixture.u.ID).Get(&user); e != nil || !ok {
		t.Fatal(e)
	}

	return &user
}

// request 验证浏览器流程状态，并保留已颁发的 CSRF 令牌
func (fixture *temporaryAccessFixture) request(t *testing.T, path string, body any, cookies []*http.Cookie, want int) (map[string]any, []*http.Cookie) {
	t.Helper()
	raw, _ := json.Marshal(body)
	method := "POST"

	if path == "/auth/session" {
		method = "GET"
	}

	if path == "/account/profile" {
		method = "PATCH"
	}

	req := httptest.NewRequest(method, data.StrConcat("http://localhost:8080/api/v1", path), bytes.NewReader(raw))
	req.Header.Set("Origin", "http://localhost:3000")
	req.Header.Set("X-Cerunite-Client", "web")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", fixture.csrfToken)

	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}

	// 在验证响应预期浏览器-流程状态后，解码该响应
	resp, e := fixture.app.Test(req, fiber.TestConfig{Timeout: 10 * time.Second})

	if e != nil {
		t.Fatal(e)
	}

	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != want {
		t.Fatalf("temporary flow %s got %d want %d: %s", path, resp.StatusCode, want, data)
	}

	var envelope struct{ Data map[string]any }

	if e = json.Unmarshal(data, &envelope); e != nil {
		t.Fatal(e)
	}

	if value, ok := envelope.Data["csrf_token"].(string); ok {
		fixture.csrfToken = value
	}

	return envelope.Data, resp.Cookies()
}

// login 使用选定的原始密码或临时密码进行认证
func (fixture *temporaryAccessFixture) login(t *testing.T, password string, want int) (map[string]any, []*http.Cookie) {
	t.Helper()
	return fixture.request(t, "/auth/login", map[string]any{"identifier": fixture.email, "password": password}, nil, want)
}

// verifyPasswordSessions 验证受限支持的会话、明确的撤销以及凭据到期
func (fixture *temporaryAccessFixture) verifyPasswordSessions(t *testing.T) {
	t.Helper()
	_, ordinary := fixture.login(t, fixture.original, 200)
	result, support := fixture.login(t, fixture.temporary, 200)
	fixture.request(t, "/device/interaction/unknown", map[string]any{"accept": true}, support, 403)
	fixture.request(t, "/mini/interaction/unknown", map[string]any{"accept": true}, support, 404)
	fixture.request(t, "/account/totp/begin", map[string]any{}, support, 403)
	fixture.request(t, "/account/passkeys/begin", map[string]any{}, support, 403)
	fixture.request(t, "/account/personal-tokens", map[string]any{"name": "Escape", "expires_in_days": 30}, support, 403)
	fixture.verifySupportIdentityLimits(t, ordinary, support)

	if result["session"].(map[string]any)["method"] != "temporary-password" {
		t.Fatal("temporary provenance missing")
	}

	var session model.Session

	if ok, e := database.E.Where("user_id=? AND support_stamp<>''", fixture.u.ID).Get(
		&session,
	); e != nil || !ok || session.ExpiresAt.After(*fixture.stored.TemporaryPasswordExpiresAt) {
		t.Fatal("unbounded support session", e)
	}

	// 撤销支持凭据后，普通密码会话应仍可正常使用
	fixture.console("DELETE", data.StrConcat(fixture.base, "/temporary-password"), nil, 200)
	result, _ = fixture.request(t, "/auth/session", nil, support, 401)

	if result["authenticated"] == true {
		t.Fatal("revoked support session still valid")
	}

	result, _ = fixture.request(t, "/auth/session", nil, ordinary, 200)

	if result["user"] == nil {
		t.Fatal("ordinary session was revoked")
	}

	fixture.login(t, fixture.temporary, 400)
	fixture.console("POST", data.StrConcat(fixture.base, "/temporary-password"), fixture.payload, 200)

	if _, err := database.E.Exec("UPDATE users SET temporary_password_expires_at=clock_timestamp()-interval '1 second' WHERE id=?", fixture.u.ID); err != nil {
		t.Fatal(err)
	}

	fixture.login(t, fixture.temporary, 400)
}

// verifySupportIdentityLimits 验证会话支持无法重命名账号或决定删除账号
func (fixture *temporaryAccessFixture) verifySupportIdentityLimits(t *testing.T, ordinary, support []*http.Cookie) {
	t.Helper()
	name := data.StrConcat("renamed_", strings.ToLower(security.UID()))
	fixture.request(t, "/account/profile", map[string]any{"username": name}, support, 403)
	fixture.request(t, "/account/deletion-request/unknown/withdraw", map[string]any{}, support, 403)

	if stored := fixture.read(t); stored.Username != nil {
		t.Fatal("support session renamed the account")
	}

	// 同一会话仍然可以编辑未签署账号的内容
	fixture.request(t, "/account/profile", map[string]any{"display_name": "Support edit"}, support, 200)

	if result, _ := fixture.request(t, "/auth/session", nil, ordinary, 200); result["user"] == nil {
		t.Fatal("refused rename revoked the ordinary session")
	}

	// 仅因缺乏请求，账号持有者的会话被拒绝
	fixture.request(t, "/account/deletion-request/unknown/withdraw", map[string]any{}, ordinary, 404)
}

// verifyTOTP 验证暂停验证因素后待处理的质询会失效，并按服务器时间检查到期状态
func (fixture *temporaryAccessFixture) verifyTOTP(t *testing.T) {
	t.Helper()
	// 在临时凭据或其验证因素权限发生变化时，取消未处理的多因素认证
	_, ordinary := fixture.login(t, fixture.original, 200)
	pending, _ := fixture.request(t, "/account/totp/begin", map[string]any{}, ordinary, 200)
	plain := pending["secret"].(string)
	code, err := totp.GenerateCode(plain, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	fixture.request(t, "/account/totp/confirm", map[string]any{"code": code}, ordinary, 200)
	secret := fixture.read(t).TOTPSecret

	if fixture.read(t).TemporaryPasswordHash != "" {
		t.Fatal("credential change left support password active")
	}

	fixture.console("POST", data.StrConcat(fixture.base, "/temporary-password"), fixture.payload, 200)
	var mfaCookies []*http.Cookie
	result, mfaCookies := fixture.login(t, fixture.temporary, 200)
	pendingID := result["challenge_id"]

	if result["mfa_required"] != true {
		t.Fatal("temporary password bypassed TOTP")
	}

	fixture.console("POST", data.StrConcat(fixture.base, "/totp-pause"), map[string]any{"duration_minutes": 15}, 200)
	code, err = totp.GenerateCode(plain, time.Now())

	if err != nil {
		t.Fatal(err)
	}

	fixture.request(t, "/auth/mfa", map[string]any{"challenge_id": pendingID, "code": code}, mfaCookies, 400)
	result, paused := fixture.login(t, fixture.temporary, 200)

	if result["session"].(map[string]any)["mfa"] != false || fixture.read(t).TOTPSecret != secret {
		t.Fatal("pause removed secret or forged MFA")
	}

	fixture.console("DELETE", data.StrConcat(fixture.base, "/totp-pause"), nil, 200)
	result, _ = fixture.request(t, "/auth/session", nil, paused, 401)

	if result["authenticated"] == true {
		t.Fatal("resumed TOTP retained bypass session")
	}

	result, _ = fixture.login(t, fixture.original, 200)

	if result["mfa_required"] != true {
		t.Fatal("TOTP did not resume")
	}
	// 在服务器时钟上设置到期暂停，不依赖界面计时器
	fixture.console("POST", data.StrConcat(fixture.base, "/totp-pause"), map[string]any{"duration_minutes": 1}, 200)

	if _, err = database.E.Exec("UPDATE users SET totp_paused_until=clock_timestamp()-interval '1 second' WHERE id=?", fixture.u.ID); err != nil {
		t.Fatal(err)
	}

	result, _ = fixture.login(t, fixture.original, 200)

	if result["mfa_required"] != true {
		t.Fatal("expired pause bypassed TOTP")
	}

	fixture.console("DELETE", data.StrConcat(fixture.base, "/temporary-password"), nil, 200)
}
