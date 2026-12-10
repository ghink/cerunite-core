package handler

import (
	"net/http"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// TestBrowserVerificationLockouts 通过已注册的登录、提升和续订路由来检查累积保护
func TestBrowserVerificationLockouts(t *testing.T) {
	fixture := newBoundaryFixture(t)
	_, err := database.E.Exec(`INSERT INTO instance_settings(key,value) VALUES('identity',
 '{"lockout_attempts":3,"lockout_minutes":1,"security_notifications":true}'::jsonb)
 ON CONFLICT(key) DO UPDATE SET value=instance_settings.value||EXCLUDED.value`)

	if err != nil {
		t.Fatal(err)
	}

	for _, locale := range []string{"en", "zh-CN"} {
		t.Run(data.StrConcat("MFA/", locale), func(t *testing.T) { testBrowserFactorLock(t, fixture.app, locale) })
		t.Run(data.StrConcat("password/", locale), func(t *testing.T) { testBrowserPasswordLock(t, fixture.app, locale) })
	}
}

// testBrowserFactorLock 在新的质询和管理员提升中保留失败记录
func testBrowserFactorLock(t *testing.T, app *fiber.App, locale string) {
	user, _, signedIn := reauthenticationBrowser(t, app)
	secret, err := security.Seal("JBSWY3DPEHPK3PXP")

	if err != nil {
		t.Fatal(err)
	}

	if _, err := database.E.Exec("UPDATE users SET totp_secret=? WHERE id=?", secret, user.ID); err != nil {
		t.Fatal(err)
	}

	recovery := "verification-recovery-proof"

	if _, err := database.E.Insert(&model.RecoveryCode{UserID: user.ID, Hash: testutil.Must(security.MAC(data.StrConcat(
		"recovery:",
		user.ID,
		":",
		recovery,
	)))}); err != nil {
		t.Fatal(err)
	}

	// 汇总不同质询中的失败次数以及管理员提升情况
	browser := &credentialBrowser{t: t, app: app, cookies: map[string]*http.Cookie{}}
	primary := map[string]any{"identifier": *user.Email, "password": "Original-password-2026!"}
	old := verificationRequest(t, browser, locale, "/auth/login", primary, 200).Data["challenge_id"]

	for range 2 {
		current := verificationRequest(t, browser, locale, "/auth/login", primary, 200).Data["challenge_id"]
		verificationRequest(t, browser, locale, "/auth/mfa", map[string]any{"challenge_id": current, "code": "failed"}, 400)
	}

	locked := verificationRequest(t, signedIn, locale, "/admin-auth/totp", map[string]any{"code": "failed"}, 429)
	assertVerificationLockMessage(t, locked.Message, locale, "second factor")
	verificationRequest(t, browser, locale, "/auth/login", primary, 429)
	proof := map[string]any{"challenge_id": old, "code": recovery}
	verificationRequest(t, browser, locale, "/auth/mfa", proof, 429)
	expireVerificationLock(t, user.ID, "mfa")
	verificationRequest(t, browser, locale, "/auth/mfa", proof, 400)
	fresh := verificationRequest(t, browser, locale, "/auth/login", primary, 200).Data["challenge_id"]
	proof["challenge_id"] = fresh
	verificationRequest(t, browser, locale, "/auth/mfa", proof, 200)
	var failures, notices int

	if err := database.E.DB().QueryRow("SELECT failures FROM auth_verification_attempts WHERE user_id=$1 AND purpose='mfa'", user.ID).Scan(
		&failures,
	); err != nil || failures != 0 {
		t.Fatal("new successful challenge did not clear failures", failures, err)
	}

	if err := database.E.DB().QueryRow(data.StrConcat(
		"SELECT count(*) FROM delivery_jobs WHERE kind='security' AND payload->>'type'='auth.mfa_locked' AND ",
		"payload->'data'->>'target_uid'=$1",
	), user.UID).Scan(&notices); err != nil || notices != 1 {
		t.Fatal("browser lock notification was missing or duplicated", notices, err)
	}
}

// testBrowserPasswordLock 在过期后允许续订之前，先返回一个本地化的锁定状态
func testBrowserPasswordLock(t *testing.T, app *fiber.App, locale string) {
	user, _, browser := reauthenticationBrowser(t, app)

	for range 2 {
		verificationRequest(t, browser, locale, "/auth/reauth", map[string]any{"password": "incorrect-password"}, 400)
	}

	locked := verificationRequest(t, browser, locale, "/auth/reauth", map[string]any{"password": "incorrect-password"}, 429)
	assertVerificationLockMessage(t, locked.Message, locale, "password reauthentication")
	proof := map[string]any{"password": "Original-password-2026!"}
	verificationRequest(t, browser, locale, "/auth/reauth", proof, 429)
	expireVerificationLock(t, user.ID, "reauthentication")
	verificationRequest(t, browser, locale, "/auth/reauth", proof, 200)
}

// assertVerificationLockMessage 验证请求接口语言中的可操作公共文本
func assertVerificationLockMessage(t *testing.T, message, locale, factor string) {
	t.Helper()
	expected := data.StrConcat(factor, " is temporarily locked")

	if factor == "second factor" {
		expected = "second-factor verification is temporarily locked"
	}

	if locale == "zh-CN" {
		expected = "暂时锁定"
	}

	if !strings.Contains(strings.ToLower(message), expected) {
		t.Fatal("lock response lost its localised explanation", locale)
	}
}
