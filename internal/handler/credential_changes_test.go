package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"github.com/gofiber/fiber/v3"
	"github.com/pquerna/otp/totp"
	"go.gh.ink/toolbox/data"
)

// credentialBrowser 在凭据回归请求中保留浏览器身份验证
type credentialBrowser struct {
	t       *testing.T
	app     *fiber.App
	cookies map[string]*http.Cookie
	csrf    string
}

// request 发送一个凭据回归请求，并保留返回的认证状态
func (b *credentialBrowser) request(path string, payload any, status int, expectedCode ...string) map[string]any {
	b.t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		b.t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, data.StrConcat("http://localhost:8080/api/v1", path), bytes.NewReader(raw))
	req.Header.Set("Origin", "http://localhost:3000")
	req.Header.Set("X-Cerunite-Client", "web")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", b.csrf)
	for _, cookie := range b.cookies {
		req.AddCookie(cookie)
	}
	response, err := b.app.Test(req, fiber.TestConfig{Timeout: 10 * time.Second})

	if err != nil {
		b.t.Fatal(err)
	}
	defer response.Body.Close()
	return b.readReply(path, response, status, expectedCode)
}

// readReply 验证结果并保留浏览器 Cookie 和 CSRF 凭证
func (b *credentialBrowser) readReply(path string, response *http.Response, status int, expectedCode []string) map[string]any {
	b.t.Helper()
	for _, cookie := range response.Cookies() {
		b.cookies[cookie.Name] = cookie
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		b.t.Fatal(err)
	}
	if response.StatusCode != status {
		b.t.Fatalf("%s returned %d, expected %d: %s", path, response.StatusCode, status, body)
	}
	var envelope struct {
		Data      map[string]any
		ErrorCode string `json:"error_code"`
	}

	if err = json.Unmarshal(body, &envelope); err != nil {
		b.t.Fatal(err)
	}
	if len(expectedCode) > 0 && envelope.ErrorCode != expectedCode[0] {
		b.t.Fatalf("%s returned failure code %q, want %q", path, envelope.ErrorCode, expectedCode[0])
	}
	if csrf, ok := envelope.Data["csrf_token"].(string); ok {
		b.csrf = csrf
	}
	return envelope.Data
}

// credentialUser 使用临时访问记录创建原始密码账号
func credentialUser(t *testing.T, app *fiber.App, expired bool) (*model.User, *credentialBrowser) {
	t.Helper()
	hash, err := security.HashPassword("Original-password-2026!")
	if err != nil {
		t.Fatal(err)
	}
	email := data.StrConcat(security.UID(), "@example.test")
	deadline := time.Now().Add(time.Hour)
	if expired {
		deadline = time.Now().Add(-time.Hour)
	}
	u := &model.User{ID: security.UUID(), UID: security.UID(), Email: &email, PasswordHash: hash, TemporaryPasswordHash: hash,
		TemporaryPasswordExpiresAt: &deadline}
	if _, err = database.E.Insert(u); err != nil {
		t.Fatal(err)
	}
	return u, &credentialBrowser{t: t, app: app, cookies: map[string]*http.Cookie{}}
}

// testCredentialChangeContinuity 验证凭据更改和会话投递是否保持原子性
func testCredentialChangeContinuity(t *testing.T, app *fiber.App) {
	t.Run("totp with active temporary access", func(t *testing.T) { testTOTPChangeSnapshot(t, app, false) })
	t.Run("totp with expired temporary access", func(t *testing.T) { testTOTPChangeSnapshot(t, app, true) })
	t.Run("mandatory password replacement", func(t *testing.T) { testPasswordChangeSnapshot(t, app) })
	t.Run("temporary factor pause", func(t *testing.T) { testPausedPasswordChange(t, app) })
	t.Run("session failure rolls back enrolment", func(t *testing.T) { testTOTPChangeRollback(t, app) })
	t.Run("registration password correction", func(t *testing.T) { testRegistrationPasswordCorrection(t, app) })
}

// testTOTPChangeSnapshot 验证注册，发送恢复代码和临时替代会话
func testTOTPChangeSnapshot(t *testing.T, app *fiber.App, expired bool) {
	u, browser := credentialUser(t, app, expired)
	browser.request("/auth/login", map[string]any{"identifier": *u.Email, "password": "Original-password-2026!"}, 200)
	// 区分缺失的设置和错误配置的代码，即使这些代码仍然可以完成任务
	browser.request("/account/totp/confirm", map[string]any{"code": "123456"}, 400, "totp_enrolment_expired")
	pending := browser.request("/account/totp/begin", map[string]any{}, 200)
	browser.request("/account/totp/confirm", map[string]any{"code": "short"}, 400, "totp_code_invalid")
	code, err := totp.GenerateCode(pending["secret"].(string), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	result := browser.request("/account/totp/confirm", map[string]any{"code": code}, 200)
	if len(result["recovery_codes"].([]any)) != 10 {
		t.Fatal("enrolment did not deliver recovery codes")
	}
	session, updated, err := auth.SessionFromRequest(context.Background(), browser.cookies[auth.CookieName("account")].Value, "account")
	if err != nil || !session.MFA || updated.TOTPSecret == "" || updated.TemporaryPasswordHash != "" || updated.TemporaryPasswordExpiresAt != nil {
		t.Fatal("enrolment did not produce a current account session", err)
	}
}

// testPasswordChangeSnapshot 验证强制替换操作，返回已认证的账号信息
func testPasswordChangeSnapshot(t *testing.T, app *fiber.App) {
	u, browser := credentialUser(t, app, true)
	if _, err := database.E.Exec("UPDATE users SET must_change_password=true WHERE id=?", u.ID); err != nil {
		t.Fatal(err)
	}
	pending := browser.request("/auth/login", map[string]any{"identifier": *u.Email, "password": "Original-password-2026!"}, 200)
	result := browser.request("/auth/password/complete", map[string]any{"challenge_id": pending["challenge_id"], "password": "Replacement-password-2026!"}, 200)
	if result["user"] == nil || result["session"] == nil {
		t.Fatal("replacement did not return authentication state")
	}
	_, updated, err := auth.SessionFromRequest(context.Background(), browser.cookies[auth.CookieName("account")].Value, "account")
	if err != nil || updated.MustChangePassword || updated.TemporaryPasswordHash != "" || !security.VerifyPassword(updated.PasswordHash,
		"Replacement-password-2026!") {
		t.Fatal("replacement did not persist current credentials", err)
	}
}

// testPausedPasswordChange 通过暂停验证因素来拒绝永久更换凭据
func testPausedPasswordChange(t *testing.T, app *fiber.App) {
	u, browser := credentialUser(t, app, false)
	secret, err := security.Seal("JBSWY3DPEHPK3PXP")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = database.E.Exec("UPDATE users SET totp_secret=?,must_change_password=true WHERE id=?", secret, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = database.E.Exec("UPDATE users SET totp_paused_until=now()+interval '1 hour' WHERE id=?", u.ID); err != nil {
		t.Fatal(err)
	}
	browser.request("/auth/login", map[string]any{"identifier": *u.Email, "password": "Original-password-2026!"}, 403)
}

// testTOTPChangeRollback 验证替换会话失败后是否回滚验证因素注册
func testTOTPChangeRollback(t *testing.T, app *fiber.App) {
	u, browser := credentialUser(t, app, false)
	browser.request("/auth/login", map[string]any{"identifier": *u.Email, "password": "Original-password-2026!"}, 200)
	pending := browser.request("/account/totp/begin", map[string]any{}, 200)
	if _, err := database.E.Exec(
		"CREATE FUNCTION reject_review_session() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'session issuance unavailable'; END $$"); err != nil {
		t.Fatal(err)
	}
	defer database.E.Exec("DROP FUNCTION reject_review_session() CASCADE")
	if _, err := database.E.Exec(
		"CREATE TRIGGER reject_review_session BEFORE INSERT ON sessions FOR EACH ROW EXECUTE FUNCTION reject_review_session()"); err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(pending["secret"].(string), time.Now())

	if err != nil {
		t.Fatal(err)
	}
	browser.request("/account/totp/confirm", map[string]any{"code": code}, 500)
	_, stored, err := auth.SessionFromRequest(context.Background(), browser.cookies[auth.CookieName("account")].Value, "account")
	if err != nil || stored.TOTPSecret != "" || stored.TemporaryPasswordHash == "" {
		t.Fatal("failed session issuance committed credential changes", err)
	}
	count, err := database.E.Where("user_id=?", u.ID).Count(new(model.RecoveryCode))
	if err != nil || count != 0 {
		t.Fatal("failed session issuance committed recovery codes", err)
	}
}

// testRegistrationPasswordCorrection 验证策略拒绝后是否留下可修正的代码
func testRegistrationPasswordCorrection(t *testing.T, app *fiber.App) {
	browserToken, id, code := security.Token(), security.Token(), "123456"
	challenge := auth.CodeChallenge{
		Identifier: data.StrConcat(security.UID(), "@example.test"),
		Purpose:    "register",
		Hash:       testutil.Must(security.MAC(strings.Join([]string{id, code}, ":"))),
		Browser:    security.Digest(browserToken),
		Audience:   "account",
	}
	if err := cache.Put(context.Background(), "code", id, challenge, time.Minute); err != nil {
		t.Fatal(err)
	}

	browser := &credentialBrowser{t: t, app: app, cookies: map[string]*http.Cookie{auth.CookieName("browser"): {Name: auth.CookieName("browser"),
		Value: browserToken}}}
	body := map[string]any{"challenge_id": id, "code": code, "password": "short", "display_name": "Registration test"}
	browser.request("/auth/register", body, 400)
	var retained auth.CodeChallenge
	if err := cache.Get(context.Background(), "code", id, &retained); err != nil {
		t.Fatal("password policy rejection consumed the challenge", err)
	}

	body["password"] = "A-corrected-password-2026!"
	browser.request("/auth/register", body, 200)
	if err := cache.Get(context.Background(), "code", id, &retained); err == nil {
		t.Fatal("successful registration left its challenge reusable")
	}
}
