package auth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	authsvc "git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"github.com/gofiber/fiber/v3"
	"github.com/pquerna/otp/totp"
	"github.com/redis/go-redis/v9"
	"go.gh.ink/toolbox/data"
)

// TestMain 在运行身份验证测试之前，设置处理程序的时区
func TestMain(m *testing.M) {
	// 在 HTTP 后台 goroutines 启动之前，设置处理程序的时区
	time.Local = time.FixedZone("UTC+8", 8*60*60)
	os.Exit(m.Run())
}

// TestAuthenticationLifecycle 执行独立的身份验证和会话生命周期管理
func TestAuthenticationLifecycle(t *testing.T) {
	fixture := newAuthenticationFixture(t)
	fixture.verifyRegistration(t)
	fixture.verifySessionExpiry(t)
	fixture.verifyPasskeys(t)
	totpCode, recovery := fixture.verifyTOTPEnrolment(t)
	again := fixture.verifyRecoveryLogin(t, totpCode, recovery)
	fixture.verifyPasswordReset(t, recovery, again)
	fixture.verifyDisabledSession(t)
	fixture.verifyAccountSwitch(t)
	fixture.verifyCanonicalRateLimit(t)
}

// verifyRegistration 验证与浏览器相关的注册、公共标识符以及重放拒绝
func (fixture *authenticationFixture) verifyRegistration(t *testing.T) {
	t.Helper()
	clearAuthenticationCodeLimit()
	fixture.request(t, "/session", nil, 401)
	challenge := fixture.request(t, "/code", map[string]any{"identifier": "+12025550183", "purpose": "register"}, 200)
	code := <-fixture.codes
	saved := fixture.cookies
	fixture.cookies = map[string]*http.Cookie{}
	fixture.request(t, "/register", map[string]any{"challenge_id": challenge["challenge_id"], "code": code, "password": "test-password-long"}, 400)
	fixture.cookies = saved
	fixture.registered = fixture.request(t, "/register", map[string]any{
		"challenge_id": challenge["challenge_id"], "code": code, "password": "test-password-long", "display_name": "Integration Test",
	}, 200)
	fixture.uid = fixture.registered["user"].(map[string]any)["uid"].(string)
	if !security.ValidUID(fixture.uid) {
		t.Fatal("invalid public UID")
	}

	var err error
	fixture.user, err = repository.ByUID(context.Background(), fixture.uid)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.E.ID(fixture.user.ID).Delete(new(model.User)) })
	encoded, _ := json.Marshal(fixture.registered)
	if bytes.Contains(encoded, []byte(fixture.user.ID)) {
		t.Fatal("internal UUID leaked")
	}
	fixture.request(t, "/register", map[string]any{"challenge_id": challenge["challenge_id"], "code": code, "password": "test-password-long"}, 400)
}

// verifySessionExpiry 验证数据库时区处理以及持久化会话的有效性
func (fixture *authenticationFixture) verifySessionExpiry(t *testing.T) {
	t.Helper()
	stored := new(model.Session)
	found, e := database.E.Where("token_hash = ?", security.Digest(fixture.cookies[authsvc.CookieName("account")].Value)).Get(stored)
	if e != nil || !found {
		t.Fatal("stored session absent", e)
	}
	var rawExpiry, timeZone string
	var rawValid bool
	query := "SELECT expires_at::text, expires_at > CURRENT_TIMESTAMP, current_setting('TimeZone') FROM sessions WHERE token_hash = $1"
	e = database.E.DB().DB.QueryRow(query, security.Digest(fixture.cookies[authsvc.CookieName("account")].Value)).Scan(&rawExpiry, &rawValid, &timeZone)
	if e != nil {
		t.Fatal(e)
	}
	if !rawValid || time.Until(stored.ExpiresAt) < 59*time.Minute || time.Until(stored.ExpiresAt) > 61*time.Minute {
		t.Fatalf("timezone regression: raw expiry=%s valid=%v zone=%s parsed=%s", rawExpiry, rawValid, timeZone, stored.ExpiresAt)
	}

	_, _, e = authsvc.SessionFromRequest(context.Background(), fixture.cookies[authsvc.CookieName("account")].Value, "account")
	if e != nil {
		t.Fatal("session lookup", e)
	}
	fixture.request(t, "/session", nil, 200)
}

// verifyPasskeys 验证通行密钥的注册、身份验证以及验证因素的时效性
func (fixture *authenticationFixture) verifyPasskeys(t *testing.T) {
	t.Helper()
	virtual := newVirtualPasskey(t, fixture.uid)
	registration := fixture.request(t, "/account/passkeys/begin", map[string]any{}, 200)
	attestation := virtual.register(t, registration["public_key"].(map[string]any), fixture.origin)
	fixture.request(t, "/account/passkeys/finish", map[string]any{
		"challenge_id": registration["challenge_id"], "credential": attestation, "name": "Virtual authenticator",
	}, 200)
	elevation := fixture.request(t, "/account/passkeys/elevation", map[string]any{}, 200)
	allowed := elevation["public_key"].(map[string]any)["allowCredentials"]
	if list, ok := allowed.([]any); !ok || len(list) != 1 || list[0].(map[string]any)["id"] != attestation["id"] {
		t.Fatal("elevation did not select the enrolled account passkey")
	}
	ceremony := fixture.request(t, "/passkey/begin", map[string]any{}, 200)
	assertion := virtual.assert(t, ceremony["public_key"].(map[string]any), fixture.origin, 0x05, 2)
	passkeySession := fixture.request(t, "/passkey/finish", map[string]any{"challenge_id": ceremony["challenge_id"], "credential": assertion}, 200)
	if passkeySession["session"].(map[string]any)["mfa"] != true {
		t.Fatal("UV passkey did not satisfy MFA")
	}
	fixture.request(t, "/passkey/finish", map[string]any{"challenge_id": ceremony["challenge_id"], "credential": assertion}, 400)

	for _, invalid := range []struct {
		origin  string
		flags   byte
		counter uint32
	}{{"http://evil.localhost:3000", 0x05, 3}, {fixture.origin, 0x01, 3}, {fixture.origin, 0x05, 1}} {
		ceremony = fixture.request(t, "/passkey/begin", map[string]any{}, 200)
		assertion = virtual.assert(t, ceremony["public_key"].(map[string]any), invalid.origin, invalid.flags, invalid.counter)
		fixture.request(t, "/passkey/finish", map[string]any{"challenge_id": ceremony["challenge_id"], "credential": assertion}, 400)
	}
	t.Run("reauthentication factor freshness", func(t *testing.T) {
		testPasskeyReauthentication(t, virtual, fixture.origin, func(route string, payload any, want int) map[string]any {
			return fixture.request(t, route, payload, want)
		})
	})
}

// verifyTOTPEnrolment 验证 CSRF 保护、并发注册替换以及恢复码发放功能
func (fixture *authenticationFixture) verifyTOTPEnrolment(t *testing.T) (string, []any) {
	t.Helper()
	csrfSaved := fixture.csrf
	fixture.csrf = "invalid"
	fixture.request(t, "/account/totp/begin", map[string]any{}, 403)
	fixture.csrf = csrfSaved
	enrolment := fixture.request(t, "/account/totp/begin", map[string]any{}, 200)
	totpCode, _ := totp.GenerateCode(enrolment["secret"].(string), time.Now())
	currentSession, currentUser, e := authsvc.SessionFromRequest(context.Background(), fixture.cookies[authsvc.CookieName("account")].Value, "account")
	if e != nil {
		t.Fatal("session precondition", e)
	}
	tx := database.E.NewSession()
	if e = tx.Begin(); e != nil {
		t.Fatal(e)
	}
	if e = authsvc.LockCurrent(tx, currentSession, currentUser); e != nil {
		t.Fatal("lock precondition", e)
	}
	_ = tx.Rollback()
	_ = tx.Close()

	// 在确认过程中验证待处理的注册信息，然后再进行替换
	var pending struct{ Secret, SessionID string }
	if e = cache.Get(context.Background(), "totp-enrol", fixture.user.ID, &pending); e != nil {
		t.Fatal("pending precondition", e)
	}
	opened, e := security.Open(pending.Secret)
	if e != nil {
		t.Fatal("secret precondition", e)
	}
	if _, valid := authsvc.TOTPStep(opened, totpCode, time.Now()); !valid {
		t.Fatal("TOTP precondition")
	}

	const replacement = "KRSXG5DSNFXGOIDB"
	replacementSecret, err := security.Seal(replacement)
	if err != nil {
		t.Fatal(err)
	}
	replacementHook := &replaceEnrolmentHook{key: testutil.Must(cache.Key("totp-enrol", fixture.user.ID)), replace: func(ctx context.Context) error {
		return cache.Put(ctx, "totp-enrol", fixture.user.ID, struct{ Secret, SessionID string }{replacementSecret, currentSession.ID}, 5*time.Minute)
	}}
	cache.R.AddHook(replacementHook)
	fixture.request(t, "/account/totp/confirm", map[string]any{"code": totpCode}, 400)
	if !replacementHook.replaced.Load() {
		t.Fatal("enrolment replacement was not exercised")
	}
	unchanged, err := repository.ByUID(context.Background(), fixture.uid)
	if err != nil || unchanged.TOTPSecret != "" {
		t.Fatal("concurrent replacement installed an unverified TOTP secret", err)
	}

	// 完成替换，并保留其恢复代码以备后续流程使用
	totpCode, _ = totp.GenerateCode(replacement, time.Now())
	confirmed := fixture.request(t, "/account/totp/confirm", map[string]any{"code": totpCode}, 200)
	recovery := confirmed["recovery_codes"].([]any)
	if len(recovery) != 10 {
		t.Fatal("missing recovery codes")
	}
	return totpCode, recovery
}

// verifyRecoveryLogin 验证多因素认证执行情况以及一次性恢复代码
func (fixture *authenticationFixture) verifyRecoveryLogin(t *testing.T, totpCode string, recovery []any) map[string]any {
	t.Helper()
	login := fixture.request(t, "/login", map[string]any{"identifier": "+12025550183", "password": "test-password-long"}, 200)
	if login["mfa_required"] != true {
		t.Fatal("TOTP did not block session issuance")
	}
	fixture.request(t, "/mfa", map[string]any{"challenge_id": login["challenge_id"], "code": totpCode}, 400)
	completed := fixture.request(t, "/mfa", map[string]any{"challenge_id": login["challenge_id"], "code": recovery[0]}, 200)
	var session model.Session
	sessionID := completed["session"].(map[string]any)["id"]

	if found, err := database.E.ID(sessionID).Get(
		&session,
	); err != nil || !found || session.Proof.Primary != model.FactorPassword || session.Proof.Second != model.FactorRecoveryCode {
		t.Fatal("recovery login lost the verified factor attribution", err)
	}
	again := fixture.request(t, "/login", map[string]any{"identifier": "+12025550183", "password": "test-password-long"}, 200)
	fixture.request(t, "/mfa", map[string]any{"challenge_id": again["challenge_id"], "code": recovery[0]}, 400)
	var events, remaining int
	query := "SELECT count(*),COALESCE(max((details->>'codes_remaining')::int),0) FROM audits WHERE event='auth.recovery_code_used' AND target=$1"
	if err := database.E.DB().QueryRow(query, fixture.uid).Scan(&events, &remaining); err != nil || events != 1 || remaining != 9 {
		t.Fatal("recovery consumption audit lost its single-use count", events, remaining, err)
	}
	return again
}

// verifyPasswordReset 检查重置权限并撤销旧的认证流程
func (fixture *authenticationFixture) verifyPasswordReset(t *testing.T, recovery []any, again map[string]any) {
	t.Helper()
	clearAuthenticationCodeLimit()
	reset := fixture.request(t, "/code", map[string]any{"identifier": "+12025550183", "purpose": "reset"}, 200)
	resetCode := <-fixture.codes
	fixture.request(t, "/reset", map[string]any{"challenge_id": reset["challenge_id"], "code": resetCode, "password": "new-password-long"}, 400)
	fixture.request(t, "/reset", map[string]any{
		"challenge_id": reset["challenge_id"], "code": resetCode, "password": "new-password-long", "totp_code": recovery[1],
	}, 200)
	fixture.request(t, "/session", nil, 401)

	// 在用新密码登录之前，拒绝预重置的身份验证流程
	fixture.request(t, "/mfa", map[string]any{"challenge_id": again["challenge_id"], "code": recovery[2]}, 400)
	fixture.request(t, "/login", map[string]any{"identifier": "+12025550183", "password": "test-password-long"}, 400)
	fresh := fixture.request(t, "/login", map[string]any{"identifier": "+12025550183", "password": "new-password-long"}, 200)
	fixture.request(t, "/mfa", map[string]any{"challenge_id": fresh["challenge_id"], "code": recovery[2]}, 200)
}

// verifyDisabledSession 检查账号禁用情况以及公共标识符边界
func (fixture *authenticationFixture) verifyDisabledSession(t *testing.T) {
	t.Helper()
	_, err := database.E.ID(fixture.user.ID).Cols("disabled").Update(&model.User{Disabled: true})
	if err != nil {
		t.Fatal(err)
	}
	fixture.request(t, "/session", nil, 401)
	if strings.Contains(fmt.Sprint(fixture.registered), fixture.user.ID) {
		t.Fatal("UUID crossed HTTP boundary")
	}
}

// verifyAccountSwitch 检查账号切换时是否需要等待前一个用户的锁定状态
func (fixture *authenticationFixture) verifyAccountSwitch(t *testing.T) {
	t.Helper()
	otherEmail := data.StrConcat("switch-", fixture.uid, "@example.test")
	other := &model.User{ID: security.UUID(), UID: security.UID(), Email: &otherEmail, PasswordHash: fixture.user.PasswordHash, DisplayName: "Switch target"}

	if _, err := database.E.Insert(other); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { database.E.ID(other.ID).Delete(new(model.User)) })
	held := database.E.NewSession()
	t.Cleanup(func() { held.Close() })

	if err := held.Begin(); err != nil {
		t.Fatal(err)
	}

	if _, err := held.Exec("SELECT id FROM users WHERE id = ? FOR UPDATE", fixture.user.ID); err != nil {
		t.Fatal(err)
	}

	// 在持有原始用户的锁的情况下启动账号切换
	started := make(chan struct{})
	finished := make(chan error, 1)
	fixture.app.Post("/test/switch", func(c fiber.Ctx) error {
		close(started)
		input := authsvc.BrowserAuthentication{
			Browser: browsertransport.Binding(c), EnsureBrowser: func() string { return browsertransport.EnsureBinding(c) },
			PreviousToken: c.Cookies(authsvc.CookieName(authsvc.BrowserAudience(c.Context()))), Address: c.IP(), UserAgent: c.Get("User-Agent"),
		}
		result, err := authsvc.CompleteAuthentication(c.Context(), other, authsvc.PrimaryEvidence(model.FactorPassword), input)
		if err != nil {
			return err
		}
		browsertransport.SetSession(c, result.Session, result.Token)
		return c.SendStatus(http.StatusOK)
	})
	switchRequest := httptest.NewRequest(http.MethodPost, "http://localhost:8080/test/switch", nil)
	switchRequest.Header.Set("Origin", fixture.origin)

	for _, cookie := range fixture.cookies {
		switchRequest.AddCookie(cookie)
	}

	go func() {
		response, e := fixture.app.Test(switchRequest, fiber.TestConfig{Timeout: 10 * time.Second})

		if e == nil {
			defer response.Body.Close()

			if response.StatusCode != 200 {
				e = fmt.Errorf("account switch status %d", response.StatusCode)
			}
		}

		finished <- e
	}()

	<-started

	select {
	case e := <-finished:
		t.Fatalf("account switch bypassed old-user lock: %v", e)
	case <-time.After(100 * time.Millisecond):
	}

	if err := held.Commit(); err != nil {
		t.Fatal(err)
	}

	select {
	case e := <-finished:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("account switch did not resume after lock release")
	}
}

// verifyCanonicalRateLimit 验证相同的登录标识符是否拥有相同的尝试限制
func (fixture *authenticationFixture) verifyCanonicalRateLimit(t *testing.T) {
	t.Helper()
	canonical := data.StrConcat("missing-", fixture.uid, "@example.test")
	for i := range 10 {
		fixture.request(
			t,
			"/login",
			map[string]any{"identifier": data.StrConcat(strings.Repeat(" ", i), strings.ToUpper(canonical)), "password": "incorrect-password"},
			400,
		)
	}
	fixture.request(t, "/login", map[string]any{"identifier": canonical, "password": "incorrect-password"}, 429)
}

// replaceEnrolmentHook 模拟 Get 返回首次注册记录后立即发生的第二次并发 Begin
// 第二次 Begin 发生在 Confirm 通过 Take 原子取走记录之前
type replaceEnrolmentHook struct {
	key      string
	replaced atomic.Bool
	replace  func(context.Context) error
}

// DialHook 封装了 Redis 拨号操作测试数据
func (h *replaceEnrolmentHook) DialHook(next redis.DialHook) redis.DialHook { return next }

// ProcessPipelineHook 封装测试数据 Redis 管道命令
func (h *replaceEnrolmentHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

// ProcessHook 将 Redis 命令包裹在受控的失败中
func (h *replaceEnrolmentHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if err := next(ctx, cmd); err != nil {
			return err
		}
		args := cmd.Args()
		if cmd.Name() == "get" && len(args) > 1 && args[1] == h.key && h.replaced.CompareAndSwap(false, true) {
			return h.replace(ctx)
		}
		return nil
	}
}
