package handler

import (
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
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"github.com/gofiber/fiber/v3"
	"github.com/pquerna/otp/totp"
	"go.gh.ink/toolbox/data"
)

// auditSecuritySnapshot 保留持久账号状态及其审计投递次数
type auditSecuritySnapshot struct {
	user, sessions, recovery, passkeys string
	audits, deliveries                 int
}

// testAuditAtomicity 在无法存储审计记录时，验证并回滚安全变更
func testAuditAtomicity(t *testing.T, app *fiber.App) {
	auditNotificationSettings(t)
	resetAuditAllowances(t)
	// 允许这种情况发生
	t.Cleanup(func() { resetAuditAllowances(t) })
	t.Run("account password", func(t *testing.T) { testPasswordAuditAtomicity(t, app) })
	t.Run("account contact", func(t *testing.T) { testContactAuditAtomicity(t, app) })
	t.Run("totp disable", func(t *testing.T) { testTOTPAuditAtomicity(t, app) })
	t.Run("passkey removal", func(t *testing.T) { testPasskeyAuditAtomicity(t, app) })
	t.Run("sign-in method retention", func(t *testing.T) { testSignInMethodRetention(t, app) })
	t.Run("password reset", func(t *testing.T) { testResetAuditAtomicity(t, app) })
	t.Run("recovery regeneration", func(t *testing.T) { testRecoveryAuditAtomicity(t, app) })
	t.Run("login rotation", func(t *testing.T) { testLoginAuditAtomicity(t, app) })
	t.Run("registration", func(t *testing.T) { testRegistrationAuditAtomicity(t, app) })
}

// resetAuditAllowances 清除测试数据地址的请求和密码权限
func resetAuditAllowances(t *testing.T) {
	t.Helper()

	for _, kind := range []string{"api-ip", "password-ip"} {
		if err := cache.R.Del(context.Background(), testutil.Must(cache.Key(data.StrConcat("limit:", kind), "0.0.0.0"))).Err(); err != nil {
			t.Fatal(err)
		}
	}
}

// auditNotificationSettings 启用排队安全通知并恢复原始设置
func auditNotificationSettings(t *testing.T) {
	t.Helper()
	var original string
	found, err := database.E.SQL("SELECT value::text FROM instance_settings WHERE key='identity'").Get(&original)

	if err != nil {
		t.Fatal(err)
	}

	settings := policy.Defaults()
	settings.SecurityNotifications = true
	raw, err := json.Marshal(settings)

	if err != nil {
		t.Fatal(err)
	}

	if _, err = database.E.Exec(
		"INSERT INTO instance_settings(key,value) VALUES('identity',?::jsonb) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value", string(raw),
	); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		var err error
		if found {
			_, err = database.E.Exec("UPDATE instance_settings SET value=?::jsonb WHERE key='identity'", original)
		} else {
			_, err = database.E.Exec("DELETE FROM instance_settings WHERE key='identity'")
		}
		if err != nil {
			t.Error(err)
		}
	})
}

// rejectAtomicAudit 在返回的释放函数被调用之前，拒绝一个审计事件
func rejectAtomicAudit(t *testing.T, event string) func() {
	t.Helper()
	return rejectAuditInsert(t, event, false)
}

// rejectAuditInsert 在插入或提交时安排测试数据审计失败
func rejectAuditInsert(t *testing.T, event string, deferred bool) func() {
	t.Helper()

	if _, err := database.E.Exec(
		"CREATE FUNCTION reject_atomic_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'audit fixture unavailable'; END $$",
	); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if _, err := database.E.Exec("DROP FUNCTION IF EXISTS reject_atomic_audit() CASCADE"); err != nil {
			t.Error(err)
		}
	})
	trigger := "CREATE TRIGGER reject_atomic_audit BEFORE INSERT ON audits"
	if deferred {
		trigger = "CREATE CONSTRAINT TRIGGER reject_atomic_audit AFTER INSERT ON audits DEFERRABLE INITIALLY DEFERRED"
	}
	if _, err := database.E.Exec(data.StrConcat(trigger, " FOR EACH ROW WHEN (NEW.event='", event, "') EXECUTE FUNCTION reject_atomic_audit()")); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if _, err := database.E.Exec("DROP FUNCTION reject_atomic_audit() CASCADE"); err != nil {
			t.Fatal(err)
		}
	}
}

// auditSnapshot 读取凭据、会话和排队事件，但不保留重放计数器
func auditSnapshot(t *testing.T, user *model.User, event string) auditSecuritySnapshot {
	t.Helper()
	var state auditSecuritySnapshot
	queries := []struct {
		query  string
		result *string
	}{
		{"SELECT (to_jsonb(u)-'totp_last_step')::text FROM users u WHERE id=$1", &state.user},
		{"SELECT COALESCE(jsonb_agg(to_jsonb(s) ORDER BY s.id),'[]'::jsonb)::text FROM sessions s WHERE user_id=$1", &state.sessions},
		{"SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY r.hash),'[]'::jsonb)::text FROM recovery_codes r WHERE user_id=$1", &state.recovery},
		{"SELECT COALESCE(jsonb_agg(to_jsonb(c) ORDER BY c.id),'[]'::jsonb)::text FROM credentials c WHERE user_id=$1", &state.passkeys},
	}

	for _, query := range queries {
		if err := database.E.DB().QueryRow(query.query, user.ID).Scan(query.result); err != nil {
			t.Fatal(err)
		}
	}

	if err := database.E.DB().QueryRow("SELECT count(*) FROM audits WHERE target=$1 AND event=$2", user.UID, event).Scan(&state.audits); err != nil {
		t.Fatal(err)
	}

	if err := database.E.DB().QueryRow(
		"SELECT count(*) FROM delivery_jobs WHERE payload->'data'->>'target_uid'=$1", user.UID,
	).Scan(&state.deliveries); err != nil {
		t.Fatal(err)
	}
	return state
}

// auditSignedInUser 创建账号并获取当前浏览器会话
func auditSignedInUser(t *testing.T, app *fiber.App) (*model.User, *credentialBrowser) {
	t.Helper()
	user, browser := credentialUser(t, app, true)
	browser.request("/auth/login", map[string]any{"identifier": *user.Email, "password": "Original-password-2026!"}, 200)
	return user, browser
}

// auditCode 为某个测试数据操作创建新的与浏览器相关的验证证据
func auditCode(t *testing.T, browser *credentialBrowser, user *model.User, identifier, purpose string) map[string]any {
	t.Helper()
	name := auth.CookieName("browser")
	if browser.cookies[name] == nil {
		browser.cookies[name] = &http.Cookie{Name: name, Value: security.Token()}
	}
	id, code := security.Token(), "123456"
	challenge := auth.CodeChallenge{
		Identifier: identifier, Purpose: purpose, Hash: testutil.Must(security.MAC(strings.Join([]string{id, code}, ":"))),
		Browser: security.Digest(browser.cookies[name].Value), Audience: "account",
	}

	if user != nil {
		var stored model.User
		found, err := database.E.ID(user.ID).Get(&stored)
		if err != nil || !found {
			t.Fatal("verification fixture user unavailable", err)
		}
		challenge.UserID, challenge.Stamp = stored.ID, auth.AuthStamp(&stored)
	}
	if err := cache.Put(context.Background(), "code", id, challenge, time.Minute); err != nil {
		t.Fatal(err)
	}
	return map[string]any{"challenge_id": id, "code": code}
}

// assertAuditRollback 在拒绝审计写入后，比较持久安全状态
func assertAuditRollback(t *testing.T, user *model.User, event string, before auditSecuritySnapshot) {
	t.Helper()
	if after := auditSnapshot(t, user, event); after != before {
		t.Fatal("audit rejection committed account state, session state or queued deliveries")
	}
}

// assertAuditCommitted 验证恰好有一个事件及其安全通知被触发
func assertAuditCommitted(t *testing.T, user *model.User, event string, before auditSecuritySnapshot) {
	t.Helper()
	after := auditSnapshot(t, user, event)
	if after.audits != before.audits+1 || after.deliveries <= before.deliveries {
		t.Fatal("successful security mutation did not commit one audit and its notice")
	}
}

// testPasswordAuditAtomicity 检查密码替换和会话撤销的回滚操作
func testPasswordAuditAtomicity(t *testing.T, app *fiber.App) {
	user, browser := auditSignedInUser(t, app)
	const event = "account.password_change"
	before := auditSnapshot(t, user, event)
	release := rejectAtomicAudit(t, event)
	body := map[string]any{"current_password": "Original-password-2026!", "password": "Replacement-password-2026!"}
	browser.request("/account/password", body, 500)
	assertAuditRollback(t, user, event, before)
	release()
	browser.request("/account/password", body, 200)
	assertAuditCommitted(t, user, event, before)
}

// testContactAuditAtomicity 验证新旧联系人通知都包含相同的变更事务信息
func testContactAuditAtomicity(t *testing.T, app *fiber.App) {
	user, browser := auditSignedInUser(t, app)
	const event = "account.contact_change"
	identifier := data.StrConcat(security.UID(), "@example.test")
	before := auditSnapshot(t, user, event)
	proof := auditCode(t, browser, user, identifier, "contact")
	release := rejectAtomicAudit(t, event)
	browser.request("/account/contact", proof, 500)
	assertAuditRollback(t, user, event, before)
	release()
	browser.request("/account/contact", proof, 200)
	assertAuditCommitted(t, user, event, before)
}

// testTOTPAuditAtomicity 在审计拒绝后，保留已注册的验证因素、恢复代码和会话信息
func testTOTPAuditAtomicity(t *testing.T, app *fiber.App) {
	user, browser := auditSignedInUser(t, app)
	pending := browser.request("/account/totp/begin", map[string]any{}, 200)
	secret := pending["secret"].(string)
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	enrolled := browser.request("/account/totp/confirm", map[string]any{"code": code}, 200)

	// 拒绝同一种写操作的每种第二因素验证
	const event = "account.totp_disable"
	before := auditSnapshot(t, user, event)
	release := rejectAtomicAudit(t, event)
	code, err = totp.GenerateCode(secret, time.Now().Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	browser.request("/account/totp/disable", map[string]any{"code": code}, 500)
	assertAuditRollback(t, user, event, before)
	recovery := map[string]any{"code": enrolled["recovery_codes"].([]any)[0]}
	browser.request("/account/totp/disable", recovery, 500)
	assertAuditRollback(t, user, event, before)
	release()
	browser.request("/account/totp/disable", recovery, 200)
	assertAuditCommitted(t, user, event, before)
}

// deleteAuditPasskey 发送一个经过浏览器认证的凭据删除请求
func deleteAuditPasskey(t *testing.T, browser *credentialBrowser, id string, status int) {
	t.Helper()
	request := httptest.NewRequest(http.MethodDelete, data.StrConcat("http://localhost:8080/api/v1/account/passkeys/", id), nil)
	request.Header.Set("Origin", "http://localhost:3000")
	request.Header.Set("X-Cerunite-Client", "web")
	request.Header.Set("X-CSRF-Token", browser.csrf)
	for _, cookie := range browser.cookies {
		request.AddCookie(cookie)
	}
	response, err := browser.app.Test(request, fiber.TestConfig{Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != status {
		body, _ := io.ReadAll(response.Body)
		t.Fatalf("passkey removal returned %d, expected %d: %s", response.StatusCode, status, body)
	}
}

// testPasskeyAuditAtomicity 验证存储的凭据，等待其审计提交
func testPasskeyAuditAtomicity(t *testing.T, app *fiber.App) {
	user, browser := auditSignedInUser(t, app)
	credential := &model.Credential{ID: security.Token(), UserID: user.ID, Name: "Audit fixture", Data: "{}"}
	if _, err := database.E.Insert(credential); err != nil {
		t.Fatal(err)
	}
	const event = "account.passkey_delete"
	before := auditSnapshot(t, user, event)
	release := rejectAtomicAudit(t, event)
	deleteAuditPasskey(t, browser, credential.ID, 500)
	assertAuditRollback(t, user, event, before)
	release()
	deleteAuditPasskey(t, browser, credential.ID, 200)
	assertAuditCommitted(t, user, event, before)
}

// auditRecoveryProof 为审计测试添加第二个验证因素，并提供一个凭证
func auditRecoveryProof(t *testing.T, user *model.User) *model.RecoveryCode {
	t.Helper()
	secret, err := security.Seal("JBSWY3DPEHPK3PXP")
	if err != nil {
		t.Fatal(err)
	}
	user.TOTPSecret = secret
	if _, err := database.E.ID(user.ID).Cols("totp_secret").Update(user); err != nil {
		t.Fatal(err)
	}
	recovery := &model.RecoveryCode{UserID: user.ID, Hash: testutil.Must(security.MAC(data.StrConcat("recovery:", user.ID, ":fixture-recovery")))}

	if _, err := database.E.Insert(recovery); err != nil {
		t.Fatal(err)
	}
	return recovery
}

// testRecoveryAuditAtomicity 在无法进行替换时，保留最后的恢复凭证
func testRecoveryAuditAtomicity(t *testing.T, app *fiber.App) {
	user, browser := auditSignedInUser(t, app)
	auditRecoveryProof(t, user)
	const event = auditevent.AccountRecoveryRegenerated
	before := auditSnapshot(t, user, event)
	release := rejectAtomicAudit(t, event)
	body := map[string]any{"code": "fixture-recovery"}
	browser.request("/account/recovery-codes", body, 500)
	assertAuditRollback(t, user, event, before)
	release()
	result := browser.request("/account/recovery-codes", body, 200)
	if len(result["recovery_codes"].([]any)) != 10 {
		t.Fatal("replacement did not return ten recovery codes")
	}
	assertAuditCommitted(t, user, event, before)
}

// testResetAuditAtomicity 在审计持久性失败时，验证密码、验证因素以及凭证，并进行回滚操作
func testResetAuditAtomicity(t *testing.T, app *fiber.App) {
	user, browser := auditSignedInUser(t, app)
	recovery := auditRecoveryProof(t, user)
	const event = "auth.password_reset"
	before := auditSnapshot(t, user, event)
	body := auditCode(t, browser, user, *user.Email, "reset")
	body["password"] = "Recovered-password-2026!"
	body["totp_code"] = "fixture-recovery"
	release := rejectAtomicAudit(t, event)
	browser.request("/auth/reset", body, 500)
	assertAuditRollback(t, user, event, before)
	if found, err := database.E.Where("user_id=? AND hash=?", recovery.UserID, recovery.Hash).Exist(new(model.RecoveryCode)); err != nil || !found {
		t.Fatal("failed password reset consumed its recovery factor", err)
	}
	release()
	browser.request("/auth/reset", body, 200)
	assertAuditCommitted(t, user, event, before)
	if found, err := database.E.Where("user_id=? AND hash=?", recovery.UserID, recovery.Hash).Exist(new(model.RecoveryCode)); err != nil || found {
		t.Fatal("committed password reset left its recovery factor available", err)
	}
}

// testLoginAuditAtomicity 在审计拒绝后保留之前的会话和登录时间戳
func testLoginAuditAtomicity(t *testing.T, app *fiber.App) {
	user, browser := auditSignedInUser(t, app)
	const event = "auth.login"
	before := auditSnapshot(t, user, event)
	oldToken := browser.cookies[auth.CookieName("account")].Value
	release := rejectAtomicAudit(t, event)
	body := map[string]any{"identifier": *user.Email, "password": "Original-password-2026!"}
	browser.request("/auth/login", body, 500)
	assertAuditRollback(t, user, event, before)
	if browser.cookies[auth.CookieName("account")].Value != oldToken {
		t.Fatal("failed login changed the browser session cookie")
	}
	release()
	browser.request("/auth/login", body, 200)
	after := auditSnapshot(t, user, event)
	if after.audits != before.audits+1 || browser.cookies[auth.CookieName("account")].Value == oldToken {
		t.Fatal("successful login did not commit one audit and rotate the session")
	}
}

// testRegistrationAuditAtomicity 在两次身份验证事件都完成之前，保持注册重试功能
func testRegistrationAuditAtomicity(t *testing.T, app *fiber.App) {
	browser := &credentialBrowser{t: t, app: app, cookies: map[string]*http.Cookie{}}
	identifier := data.StrConcat(security.UID(), "@example.test")
	var deliveriesBefore, deliveriesAfter int

	if err := database.E.DB().QueryRow("SELECT count(*) FROM delivery_jobs").Scan(&deliveriesBefore); err != nil {
		t.Fatal(err)
	}

	body := auditCode(t, browser, nil, identifier, "register")
	body["password"] = "Registered-password-2026!"
	for _, event := range []string{"auth.register", "auth.login"} {
		release := rejectAtomicAudit(t, event)
		browser.request("/auth/register", body, 500)
		count, err := database.E.Where("email=?", identifier).Count(new(model.User))

		if err != nil || count != 0 {
			t.Fatal("audit rejection retained a newly registered account", event, err)
		}
		if browser.cookies[auth.CookieName("account")] != nil {
			t.Fatal("failed registration issued an account session", event)
		}
		if err := database.E.DB().QueryRow("SELECT count(*) FROM delivery_jobs").Scan(&deliveriesAfter); err != nil || deliveriesAfter != deliveriesBefore {
			t.Fatal("failed registration committed notification jobs", event, err)
		}
		release()
	}

	// 在回滚后重试原始凭证，并要求同时发生已提交的身份验证事件
	browser.request("/auth/register", body, 200)
	var user model.User
	found, err := database.E.Where("email=?", identifier).Get(&user)

	if err != nil || !found {
		t.Fatal("successful registration did not create an account", err)
	}
	for _, event := range []string{"auth.register", "auth.login"} {
		if auditSnapshot(t, &user, event).audits != 1 {
			t.Fatal("successful registration did not record one event", event)
		}
	}
}
