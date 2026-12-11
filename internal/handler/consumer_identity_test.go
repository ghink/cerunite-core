package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/repository"

	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"git.ghink.net/ghink/cerunite-core/internal/service/events"
	"git.ghink.net/ghink/cerunite-core/internal/service/notify"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	authsvc "git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// testConsumerIdentity 验证浏览器身份策略及原子生命周期投递
func testConsumerIdentity(t *testing.T, app *fiber.App) {
	fixture := newConsumerFixture(t, app)
	t.Cleanup(func() { database.E.Exec("DELETE FROM instance_settings WHERE key='identity'") })
	fixture.verifySettings()
	fixture.verifyRuntimeSettings()
	fixture.verifySMS()
	fixture.verifyPublicPolicy()
	fixture.createConsumer()
	fixture.verifyProfileAndLockout()
	fixture.verifyRecovery()
	fixture.verifyAudit()
	fixture.verifyWebhook()
	sealedJob, mail := fixture.verifyInvitation()
	fixture.verifyResetLink(sealedJob, mail)
	fixture.verifyApplicationPolicy()
	fixture.verifyDeletion()
}

// verifySettings 验证受保护的策略验证，精确翻译映射替换
func (fixture *consumerFixture) verifySettings() {
	t := fixture.t
	t.Helper()
	// 策略只能通过受保护的管理受众进行更改
	fixture.send("PATCH", "/admin/settings", map[string]any{"min_length": 16}, nil, "", 401)
	fixture.admin("PATCH", "/settings", map[string]any{"min_length": 2}, 400)

	for _, template := range []map[string]string{
		{"subject": "Code", "body": "missing code"},
		{"subject": "bad\r\nheader", "body": "{{code}}"},
		{"subject": "Code", "body": "{{code}} {{unsupported}}"},
	} {
		fixture.admin("PATCH", "/settings", map[string]any{"code_mail_templates": map[string]any{"zh-CN": template}}, 400)
	}
	// 用用户编写的新语言映射替换原映射，已移除的默认项不得重新加入
	templates := map[string]any{"fr": map[string]string{"subject": "Code {{brand}}", "body": "Votre code : {{code}}"}}
	data := fixture.admin(
		"PATCH",
		"/settings",
		map[string]any{"default_locale": "fr", "code_mail_templates": templates, "brand_name_i18n": map[string]string{"fr": "Mon compte"}},
		200,
	)

	if len(data["code_mail_templates"].(map[string]any)) != 1 {
		t.Fatal("language map merged with old defaults", data)
	}

	data = fixture.admin("GET", "/settings", nil, 200)

	if len(data["code_mail_templates"].(map[string]any)) != 1 {
		t.Fatal("removed translations reappeared", data)
	}

	fixture.admin(
		"PATCH",
		"/settings",
		map[string]any{"default_locale": "zh-CN", "code_mail_templates": policy.Defaults().CodeMailTemplates, "brand_name_i18n": map[string]string{}},
		200,
	)

	for _, image := range []string{"http://example.test/logo.svg", "javascript:alert(1)", "data:image/svg+xml,hi", "https://user:pass@example.test/logo.svg"} {
		fixture.admin("PATCH", "/settings", map[string]any{"brand_logo_url": image}, 400)
	}

	fixture.admin("PATCH", "/settings", map[string]any{"brand_name": "bad\nname"}, 400)
	fixture.admin("PATCH", "/settings", map[string]any{"brand_tagline": "bad\u202ename"}, 400)
	fixture.admin(
		"PATCH",
		"/settings",
		map[string]any{
			"min_length":           16,
			"lockout_attempts":     3,
			"brand_name":           "Consumer Test",
			"brand_logo_url":       "https://example.test/logo.svg",
			"brand_logo_light_url": "https://example.test/light.svg",
			"brand_favicon_url":    "https://example.test/icon.png",
			"brand_tagline":        "客户品牌 <safe>",
			"terms_url":            "https://example.test/terms",
		},
		200,
	)
}

// verifyRuntimeSettings 通过浏览器 API 检查实时注册和管理员会话策略
func (fixture *consumerFixture) verifyRuntimeSettings() {
	t := fixture.t
	t.Helper()
	accountCookies := fixture.adminCookies[:1]
	original, _, _ := fixture.send("GET", "/auth/session", nil, accountCookies, "", 200)
	settings := fixture.admin("PATCH", "/settings", map[string]any{
		"registration": false, "account_session_minutes": 73, "admin_session_minutes": 17, "retention_batch": 750,
	}, 200)
	fields := []string{"account_session_minutes", "admin_session_minutes", "registration", "retention_batch"}
	requireAuditFields(t, "admin.settings_updated", "instance", fixture.actor.UID, fields)
	public, _, _ := fixture.send("GET", "/public/config", nil, nil, "", 200)
	if public["registration"] != false || settings["retention_batch"] != float64(750) {
		t.Fatal("saved instance policy was not applied")
	}
	for _, key := range []string{"account_session_minutes", "admin_session_minutes", "retention_batch"} {
		if _, exists := public[key]; exists {
			t.Fatal("public configuration exposed an administrator setting", key)
		}
	}

	// 使用新保存的管理员生命周期来提升现有账号会话
	elevated, _, _ := fixture.send("POST", "/admin-auth/elevate", map[string]any{}, accountCookies, original["csrf_token"].(string), 200)
	var issued model.Session
	id := elevated["session"].(map[string]any)["id"]
	if found, err := database.E.ID(id).Get(&issued); err != nil || !found || issued.ExpiresAt.Sub(issued.CreatedAt) != 17*time.Minute {
		t.Fatal("new administrator session did not use the saved lifetime", err)
	}
	current, _, _ := fixture.send("GET", "/auth/session", nil, accountCookies, "", 200)
	if original["session"].(map[string]any)["expires_at"] != current["session"].(map[string]any)["expires_at"] {
		t.Fatal("changing session policy altered a previously issued session")
	}
	fixture.admin("PATCH", "/settings", map[string]any{"registration": true}, 200)
}

// verifySMS 验证配置了临时本地网关的短信投递功能
func (fixture *consumerFixture) verifySMS() {
	t := fixture.t
	t.Helper()
	fixture.verifySMSTemplates()
	delivered := make(chan notify.SMS, 8)
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var message notify.SMS
		if json.NewDecoder(r.Body).Decode(&message) != nil {
			t.Error("bad SMS request")
		} else {
			select {
			case delivered <- message:
			default:
				t.Error("unexpected SMS delivery backlog")
			}
		}

		w.WriteHeader(204)
	}))
	defer gateway.Close()
	smsConnector := testutil.Connector(t, "sms", map[string]any{"endpoint": gateway.URL}, map[string]string{"signing_secret": "test-only-sms-secret"})
	t.Cleanup(func() { database.E.ID(smsConnector.ID).Delete(new(connector.Record)) })
	fixture.admin("POST", "/notifications/sms/test", nil, 409) // 尚未链接电话
	phone := "+14155552673"

	if _, e := database.E.Exec("UPDATE users SET phone=? WHERE id=?", phone, fixture.actor.ID); e != nil {
		t.Fatal(e)
	}

	jobID := fixture.verifySMSDelivery(phone, delivered)
	fixture.verifySMSAuditRollback(jobID)
}

// verifySMSTemplates 验证接收方的权限并确认已保存的短信模板
func (fixture *consumerFixture) verifySMSTemplates() {
	t := fixture.t
	t.Helper()
	fixture.send("POST", "/admin/notifications/sms/test", nil, nil, "", 401)
	fixture.send("POST", "/admin/notifications/sms/test", nil, fixture.adminCookies, "", 403)
	fixture.admin("POST", "/notifications/sms/test", nil, 409)
	fixture.admin("PATCH", "/settings", map[string]any{"security_notifications_sms": true}, 409)
	templates := policy.DefaultSMSTemplates()
	templates["en"]["login"] = model.SMSTemplate{ID: "SMS_LOGIN_EN", Parameters: map[string]string{"verification": "password"}}
	fixture.admin("PATCH", "/settings", map[string]any{"sms_templates": templates}, 400)
	templates["en"]["login"] = model.SMSTemplate{ID: "SMS_LOGIN_EN", Parameters: map[string]string{"verification": "code"}}
	templates["zh-CN"]["security"] = model.SMSTemplate{ID: "SMS_NOTICE_ZH", SignName: "测试签名", Parameters: map[string]string{"description": "message"}}
	saved := fixture.admin("PATCH", "/settings", map[string]any{"sms_templates": templates}, 200)

	if saved["sms_templates"].(map[string]any)["en"].(map[string]any)["login"].(map[string]any)["template_id"] != "SMS_LOGIN_EN" {
		t.Fatal("template was not persisted")
	}
	delete(templates, "en")
	fixture.admin("PATCH", "/settings", map[string]any{"sms_templates": templates}, 200)
}

// verifySMSDelivery 验证投递目标、内容以及仪表板的脱敏处理
func (fixture *consumerFixture) verifySMSDelivery(phone string, delivered <-chan notify.SMS) int64 {
	t := fixture.t
	t.Helper()
	// 该正文无法选择接收方、模板或端点
	fixture.send("POST", "/admin/notifications/sms/test", map[string]any{"to": "+14155552674", "template_id": "EVIL", "endpoint": "https://untrusted.example"},
		fixture.adminCookies, fixture.adminSession.CSRF, 400, "en")
	fixture.send("POST", "/admin/notifications/sms/test", nil,
		fixture.adminCookies, fixture.adminSession.CSRF, 200, "en")
	var jobID int64
	var sealed string

	if e := database.E.DB().QueryRow("SELECT id,payload->>'sealed' FROM delivery_jobs WHERE kind='sms' ORDER BY id DESC LIMIT 1").Scan(&jobID, &sealed); e != nil {
		t.Fatal(e)
	}

	plain, e := security.Open(sealed)

	if e != nil {
		t.Fatal(e)
	}

	var queued notify.SMS

	if json.Unmarshal([]byte(plain), &queued) != nil || queued.To != phone || queued.TemplateID != "SMS_NOTICE_ZH" {
		t.Fatal("test message was retargeted")
	}

	message := fixture.drainUntilNotice(delivered, queued.ID, jobID)
	if message.TemplateParameters["description"] == "" || message.Purpose != "security" {
		t.Fatal("test SMS missing configured message")
	}

	_, _, view := fixture.send("GET", "/admin/deliveries", nil, fixture.adminCookies, fixture.adminSession.CSRF, 200)

	if !bytes.Contains(view, []byte(`"purpose":"test"`)) {
		t.Fatal("completed test delivery lost its purpose")
	}
	if bytes.Contains(view, []byte(phone)) || bytes.Contains(view, []byte("test-only-sms-secret")) {
		t.Fatal("delivery dashboard exposed SMS payload")
	}

	return jobID
}

// drainUntilNotice 允许有界工作协程在处理测试数据之前处理更早的任务
func (fixture *consumerFixture) drainUntilNotice(delivered <-chan notify.SMS, messageID string, jobID int64) notify.SMS {
	t := fixture.t
	t.Helper()
	ctx, cancel := context.WithTimeout(fixture.ctx, 15*time.Second)
	defer cancel()

	for range 8 {
		if err := events.Drain(ctx); err != nil {
			t.Fatal(err)
		}
		for range len(delivered) {
			if message := <-delivered; message.ID == messageID {
				return message
			}
		}
	}
	var state, result string
	if err := database.E.DB().QueryRow("SELECT state,last_result FROM delivery_jobs WHERE id=$1", jobID).Scan(&state, &result); err != nil {
		t.Fatal(err)
	}
	t.Fatalf("test SMS did not reach the fixture gateway, state %q result %q", state, result)
	return notify.SMS{}
}

// verifySMSAuditRollback 验证管理员的最新权限，并回滚已接受的短信任务
func (fixture *consumerFixture) verifySMSAuditRollback(jobID int64) {
	t := fixture.t
	t.Helper()

	if _, e := database.E.Exec("UPDATE sessions SET auth_time=now()-interval '20 minutes' WHERE id=?", fixture.adminSession.ID); e != nil {
		t.Fatal(e)
	}

	fixture.admin("POST", "/notifications/sms/test", nil, 403)

	if _, e := database.E.Exec("UPDATE sessions SET auth_time=now() WHERE id=?", fixture.adminSession.ID); e != nil {
		t.Fatal(e)
	}
	// 被拒绝的审计会撤销已接受的队列插入操作
	if _, e := database.E.Exec(data.StrConcat(
		"CREATE FUNCTION reject_sms_test_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF ",
		"NEW.event='admin.sms_notification_test' THEN RAISE EXCEPTION 'test audit failure'; END IF; RETURN NEW; ",
		"END $$",
	)); e != nil {
		t.Fatal(e)
	}

	if _, e := database.E.Exec("CREATE TRIGGER reject_sms_test BEFORE INSERT ON audits FOR EACH ROW EXECUTE FUNCTION reject_sms_test_audit()"); e != nil {
		t.Fatal(e)
	}

	fixture.admin("POST", "/notifications/sms/test", nil, 500)

	if _, e := database.E.Exec("DROP TRIGGER reject_sms_test ON audits"); e != nil {
		t.Fatal(e)
	}

	var count int

	if e := database.E.DB().QueryRow("SELECT count(*) FROM delivery_jobs WHERE kind='sms'").Scan(&count); e != nil || count != 1 {
		t.Fatal("SMS escaped rejected audit", e, count)
	}

	if _, e := database.E.Exec("DELETE FROM delivery_jobs WHERE id=?", jobID); e != nil {
		t.Fatal(e)
	}
}

// verifyPublicPolicy 验证公共配置和通行密钥品牌标识是否与保存的策略一致
func (fixture *consumerFixture) verifyPublicPolicy() {
	t := fixture.t
	t.Helper()
	public, _, _ := fixture.send("GET", "/public/config", nil, nil, "", 200)

	if public["brand_name"] != "Consumer Test" || public["password_min_length"] != float64(16) || public["registration"] != true {
		t.Fatal("public policy mismatch")
	}

	if public["brand_logo_url"] != "https://example.test/logo.svg" ||
		public["brand_logo_light_url"] != "https://example.test/light.svg" ||
		public["brand_favicon_url"] != "https://example.test/icon.png" ||
		public["brand_tagline"] != "客户品牌 <safe>" {
		t.Fatal("public branding mismatch")
	}

	wa, e := authsvc.WebAuthn(context.Background())

	if e != nil || wa.Config.RPDisplayName != "Consumer Test" {
		t.Fatal("passkey brand mismatch", e)
	}
}

// createConsumer 在发出任何普通会话之前，需要先输入初始密码进行更改
func (fixture *consumerFixture) createConsumer() {
	t := fixture.t
	t.Helper()
	created := fixture.admin(
		"POST",
		"/users",
		map[string]any{"email": "consumer-new@example.test", "username": "consumer_login", "display_name": "Consumer", "contacts_verified": true},
		200,
	)
	fixture.uid = created["user"].(map[string]any)["uid"].(string)

	if ok, e := database.E.Where("uid = ?", fixture.uid).Get(&fixture.u); e != nil || !ok {
		t.Fatal(e)
	}

	t.Cleanup(func() { database.E.ID(fixture.u.ID).Delete(new(model.User)) })

	if !fixture.u.MustChangePassword {
		t.Fatal("initial password not marked temporary")
	}

	// 在发起正常会话之前，将密码填写完成功能绑定到原始浏览器
	fixture.browser = &http.Cookie{Name: "cerunite-browser", Value: security.Token()}
	fixture.loginCookies = []*http.Cookie{fixture.browser}
	login, _, _ := fixture.send(
		"POST",
		"/auth/login",
		map[string]any{"identifier": "consumer_login", "password": created["initial_password"]},
		fixture.loginCookies,
		"",
		200,
	)
	challenge, ok := login["challenge_id"].(string)

	if !ok || login["password_change_required"] != true || login["user"] != nil {
		t.Fatal("initial password issued a normal session")
	}

	if n, e := database.E.Where("user_id = ?", fixture.u.ID).Count(new(model.Session)); e != nil || n != 0 {
		t.Fatal("session exists before password change", e)
	}

	fixture.payload = map[string]any{"challenge_id": challenge, "password": "Safe-Unrelated-Secret-2026!"}
	fixture.send("POST", "/auth/password/complete", fixture.payload, []*http.Cookie{{Name: "cerunite-browser", Value: security.Token()}}, "", 400)
	fixture.send("POST", "/auth/password/complete", map[string]any{"challenge_id": challenge, "password": "short"}, fixture.loginCookies, "", 400)
	logged, newCookies, _ := fixture.send("POST", "/auth/password/complete", fixture.payload, fixture.loginCookies, "", 200)
	fixture.userCSRF = logged["csrf_token"].(string)
	var issued model.Session
	found, err := database.E.ID(logged["session"].(map[string]any)["id"]).Get(&issued)
	if err != nil || !found || issued.ExpiresAt.Sub(issued.CreatedAt) != 73*time.Minute {
		t.Fatal("new account session did not use the saved lifetime", err)
	}

	for _, cookie := range newCookies {
		if cookie.Name == "cerunite-account" {
			fixture.loginCookies = append(fixture.loginCookies, cookie)
		}
	}

	fixture.send("POST", "/auth/password/complete", fixture.payload, fixture.loginCookies, "", 400)
	var fresh model.User

	if _, e := database.E.ID(fixture.u.ID).Get(
		&fresh,
	); e != nil || fresh.MustChangePassword || !security.VerifyPassword(fresh.PasswordHash, fixture.payload["password"].(string)) {
		t.Fatal("password change not committed", e)
	}
}

// verifyProfileAndLockout 检查个人资料允许列表、标识符锁定以及明确的管理员解锁
func (fixture *consumerFixture) verifyProfileAndLockout() {
	t := fixture.t
	t.Helper()
	// 标准个人资料在允许列表中；无法注入私有/自定义声明
	fixture.send("PATCH", "/account/profile", map[string]any{"profile": map[string]any{"admin": true}}, fixture.loginCookies, fixture.userCSRF, 400)
	fixture.send("PATCH", "/account/profile", map[string]any{"profile": map[string]any{"locale": "bad tag !"}}, fixture.loginCookies, fixture.userCSRF, 400)
	fixture.send(
		"PATCH",
		"/account/profile",
		map[string]any{"profile": map[string]any{"given_name": "Jane", "locale": "zh-CN", "address": map[string]any{"country": "CN"}}},
		fixture.loginCookies,
		fixture.userCSRF,
		200,
	)
	fixture.send("PATCH", "/account/profile", map[string]any{"profile": map[string]any{}}, fixture.loginCookies, "", 403)
	// 一个锁在正确密码下可以保持开启状态，直到管理员解锁它
	for range 3 {
		fixture.send("POST", "/auth/login", map[string]any{"identifier": "consumer_login", "password": "incorrect"}, fixture.loginCookies, "", 400)
	}

	fixture.send("POST", "/auth/login", map[string]any{"identifier": "consumer_login", "password": fixture.payload["password"]}, fixture.loginCookies, "", 429)

	if ttl, e := policy.Locked(fixture.ctx, "consumer_login"); e != nil || ttl <= 0 {
		t.Fatal("identifier not locked", e)
	}

	fixture.admin("POST", "/security/unlock", map[string]any{"identifier": "consumer_login"}, 200)
	relogged, rotatedCookies, _ := fixture.send(
		"POST",
		"/auth/login",
		map[string]any{"identifier": "consumer_login", "password": fixture.payload["password"]},
		fixture.loginCookies,
		"",
		200,
	)
	fixture.userCSRF = relogged["csrf_token"].(string)
	fixture.loginCookies = []*http.Cookie{fixture.browser}

	for _, cookie := range rotatedCookies {
		if cookie.Name == "cerunite-account" {
			fixture.loginCookies = append(fixture.loginCookies, cookie)
		}
	}
}

// verifyRecovery 验证一次性恢复凭证替换和重放拒绝机制
func (fixture *consumerFixture) verifyRecovery() {
	t := fixture.t
	t.Helper()
	// 最近的身份验证加上有效的一次性恢复凭证可以替代所有代码
	if _, e := database.E.ID(fixture.u.ID).Cols("totp_secret").Update(&model.User{TOTPSecret: "fixture"}); e != nil {
		t.Fatal(e)
	}

	oldCode := "recovery-proof-value"
	fixture.insert(&model.RecoveryCode{UserID: fixture.u.ID, Hash: testutil.Must(security.MAC(data.StrConcat("recovery:", fixture.u.ID, ":", oldCode)))})
	data, _, body := fixture.send("POST", "/account/recovery-codes", map[string]any{"code": oldCode}, fixture.loginCookies, fixture.userCSRF, 200)
	codes := data["recovery_codes"].([]any)

	if len(codes) != 10 || strings.Contains(string(body), oldCode) {
		t.Fatal("invalid recovery replacement")
	}

	var recoveryUser model.User
	database.E.ID(fixture.u.ID).Get(&recoveryUser)

	for _, proof := range []struct {
		code  string
		valid bool
	}{{oldCode, false}, {codes[0].(string), true}, {codes[0].(string), false}} {
		if valid, err := authsvc.VerifyMFA(fixture.ctx, &recoveryUser, proof.code); err != nil || valid != proof.valid {
			t.Fatal("recovery proof reuse accepted", err)
		}
	}
}

// verifyAudit 验证请求上下文，在失败时进行搜索，并导出安全的 CSV 文件
func (fixture *consumerFixture) verifyAudit() {
	t := fixture.t
	t.Helper()
	// 验证失败记录可按元数据搜索，并阻止电子表格执行 CSV 单元格中的公式
	logs := fixture.admin("GET", data.StrConcat("/audit?user=", fixture.uid, "&outcome=failure"), nil, 200)

	if logs["total"].(float64) < 1 {
		t.Fatal("failure events not recorded")
	}

	for _, item := range logs["items"].([]any) {
		v := item.(map[string]any)

		if v["request_id"] != "consumer-security-test" || v["user_agent"] != "Consumer integration browser" {
			t.Fatal("missing audit request context")
		}
	}

	entry := &model.Audit{Actor: fixture.actor.UID, Target: fixture.uid, Event: "test.export", UserAgent: "=HYPERLINK(1)"}
	fixture.insert(entry)
	_, _, csv := fixture.send("GET", "/admin/audit/export?event=test.export", nil, fixture.adminCookies, fixture.adminSession.CSRF, 200)

	if !bytes.Contains(csv, []byte("'=HYPERLINK(1)")) {
		t.Fatal("unsafe CSV export")
	}
}

// verifyWebhook 在邀请发送前，验证已签名重试和事务回滚情况
func (fixture *consumerFixture) verifyWebhook() {
	t := fixture.t
	t.Helper()
	fixture.prepareWebhook()
	fixture.admin("POST", data.StrConcat("/connectors/", fixture.endpointID, "/test"), nil, 200)

	if e := events.Drain(fixture.ctx); e != nil {
		t.Fatal(e)
	}

	var deliveryID int64
	var state string
	database.E.DB().QueryRow("SELECT id,state FROM delivery_jobs WHERE endpoint_id=$1", fixture.endpointID).Scan(&deliveryID, &state)

	if state != "pending" || fixture.hookCalls != 1 {
		t.Fatal("failed delivery not retried", state, fixture.hookCalls)
	}

	database.E.Exec("UPDATE delivery_jobs SET next_attempt_at=now() WHERE id=?", deliveryID)

	if e := events.Drain(fixture.ctx); e != nil {
		t.Fatal(e)
	}

	database.E.DB().QueryRow("SELECT state FROM delivery_jobs WHERE id=$1", deliveryID).Scan(&state)

	if state != "delivered" || fixture.hookCalls != 2 {
		t.Fatal("retry not delivered", state, fixture.hookCalls)
	}
	// 事务回滚不得导致已订阅的交付产生影响
	tx := database.E.NewSession()
	tx.Begin()
	if err := repository.WriteAudit(t.Context(), database.TransactionOf(tx), &model.Audit{Event: "auth.register", Target: fixture.uid}); err != nil {
		t.Fatal(err)
	}
	tx.Rollback()
	tx.Close()
	var jobs int
	database.E.DB().QueryRow("SELECT count(*) FROM delivery_jobs WHERE endpoint_id=$1", fixture.endpointID).Scan(&jobs)

	if jobs != 1 {
		t.Fatal("rolled back event escaped transaction")
	}
}

// verifyInvitation 验证加密的邀请、明确的兑换以及禁止重放的行为，同时注册功能处于禁用状态
func (fixture *consumerFixture) verifyInvitation() (string, events.Mail) {
	t := fixture.t
	t.Helper()
	// 邀请以加密形式投递，接受邀请时才创建用户
	// 关闭公开注册后仍可接受邀请，同一邀请只能使用一次
	mailConnector := testutil.Connector(
		t,
		"smtp",
		map[string]any{"host": "mail-fixture", "port": float64(587), "from": "accounts@example.test", "tls": "starttls"},
		map[string]string{},
	)
	t.Cleanup(func() { database.E.ID(mailConnector.ID).Delete(new(connector.Record)) })
	fixture.admin("PATCH", "/settings", map[string]any{"registration": false}, 200)
	fixture.admin("POST", "/invitations", map[string]any{"email": "invited@example.test", "display_name": "Invited"}, 200)
	var sealedJob string

	if e := database.E.DB().QueryRow("SELECT payload->>'sealed' FROM delivery_jobs WHERE kind='email' ORDER BY id DESC LIMIT 1").Scan(&sealedJob); e != nil {
		t.Fatal(e)
	}

	rawMail, e := security.Open(sealedJob)

	if e != nil {
		t.Fatal(e)
	}

	var mail events.Mail
	json.Unmarshal([]byte(rawMail), &mail)
	start := strings.Index(mail.Body, "#token=")

	if start < 0 {
		t.Fatal("invitation missing token")
	}

	linkToken, _, _ := strings.Cut(mail.Body[start+7:], "\n")

	if strings.Contains(sealedJob, linkToken) {
		t.Fatal("bearer link stored plaintext")
	}

	inspected, _, _ := fixture.send("POST", "/auth/link/inspect", map[string]any{"token": linkToken}, fixture.loginCookies, "", 200)

	if inspected["purpose"] != "invite" {
		t.Fatal("wrong link purpose")
	}

	if n, e := database.E.Where("email=?", "invited@example.test").Count(new(model.User)); e != nil || n != 0 {
		t.Fatal("invite provisioned before verification")
	}

	redeemed, _, _ := fixture.send(
		"POST",
		"/auth/link/complete",
		map[string]any{"token": linkToken, "password": "Unrelated-Invitation-2026!"},
		[]*http.Cookie{fixture.browser},
		"",
		200,
	)

	if redeemed["user"] == nil {
		t.Fatal("invite did not establish account")
	}

	fixture.send("POST", "/auth/link/complete", map[string]any{"token": linkToken, "password": "Unrelated-Invitation-2026!"}, fixture.loginCookies, "", 400)
	return sealedJob, mail
}

// verifyResetLink 验证重置链接时是否保留多因素认证，并排除链接凭据的投递视图
func (fixture *consumerFixture) verifyResetLink(sealedJob string, mail events.Mail) {
	t := fixture.t
	t.Helper()
	// 重置链接不会绕过现有的多因素认证要求
	fixture.admin("POST", data.StrConcat("/users/", fixture.uid, "/password-link"), nil, 200)
	database.E.DB().QueryRow("SELECT payload->>'sealed' FROM delivery_jobs WHERE kind='email' ORDER BY id DESC LIMIT 1").Scan(&sealedJob)
	rawMail, _ := security.Open(sealedJob)
	json.Unmarshal([]byte(rawMail), &mail)
	start := strings.Index(mail.Body, "#token=")
	resetToken, _, _ := strings.Cut(mail.Body[start+7:], "\n")
	fixture.send("POST", "/auth/link/complete", map[string]any{"token": resetToken, "password": "Unrelated-Reset-2026!"}, fixture.loginCookies, "", 400)
	// 交付面板不会返回任何秘密信息或接收方信息
	_, _, deliveryView := fixture.send("GET", "/admin/deliveries", nil, fixture.adminCookies, fixture.adminSession.CSRF, 200)

	if bytes.Contains(deliveryView, []byte(resetToken)) || bytes.Contains(deliveryView, []byte("invited@example.test")) {
		t.Fatal("delivery list leaked mail payload")
	}
}

// verifyApplicationPolicy 验证应用策略以及浏览器绑定的来源归属信息，用于登录链接
func (fixture *consumerFixture) verifyApplicationPolicy() {
	t := fixture.t
	t.Helper()
	// 策略变更包括严格的限制和允许的作用域
	application := fixture.admin(
		"POST",
		"/clients",
		map[string]any{
			"name":                 "Policy test",
			"kind":                 "public",
			"redirect_uris":        []string{"http://localhost:4000/callback"},
			"access_token_seconds": 120,
			"id_token_seconds":     300,
			"refresh_token_days":   2,
			"require_mfa":          true,
			"allowed_scopes":       []string{"openid"},
		},
		200,
	)

	if application["access_token_seconds"] != float64(120) || application["require_mfa"] != true {
		t.Fatal("application policy not saved")
	}
	// 交互元数据使用 OIDC 协议格式中的 client_id 字段，并且与浏览器绑定
	interactionID := security.Token()
	pending, _ := json.Marshal(map[string]any{"Binding": security.Digest(fixture.browser.Value), "Auth": map[string]any{"client_id": application["client_id"]}})

	if _, e := database.E.Exec(
		"INSERT INTO oidc_requests(id,data,expires_at) VALUES(?,?,?)",
		interactionID,
		string(pending),
		time.Now().Add(time.Minute),
	); e != nil {
		t.Fatal(e)
	}

	linkRequest := map[string]any{"email": fixture.email, "purpose": "login", "request_id": interactionID}
	fixture.send("POST", "/auth/link", linkRequest, []*http.Cookie{{Name: "cerunite-browser", Value: security.Token()}}, "", 400)
	fixture.send("POST", "/auth/link", linkRequest, fixture.loginCookies, "", 200)

	if err := authsvc.DrainLinkRequests(context.Background()); err != nil {
		t.Fatal(err)
	}

	var sourceClient string

	if e := database.E.DB().QueryRow(
		"SELECT client_id FROM audits WHERE target=$1 AND event='auth.link_requested' ORDER BY id DESC LIMIT 1",
		fixture.actor.UID,
	).Scan(
		&sourceClient,
	); e != nil || sourceClient != application["client_id"] {
		t.Fatal("login source client missing", sourceClient, e)
	}
}

// verifyDeletion 验证严格的 CAPTCHA 配置，并审查账号删除操作
func (fixture *consumerFixture) verifyDeletion() {
	t := fixture.t
	t.Helper()
	// 启用 CAPTCHA 而不使用秘密参数必须失败，绝不能无声地绕过保护
	fixture.admin("PATCH", "/settings", map[string]any{"captcha_enabled": true}, 400)
	// 自助删除现在需要请求；只有交互式审核才能删除
	fixture.send("DELETE", "/account/profile", map[string]any{"confirm_uid": fixture.uid}, fixture.loginCookies, fixture.userCSRF, 404)
	fixture.send("POST", "/account/deletion-request", map[string]any{"confirm_uid": fixture.actor.UID}, fixture.loginCookies, fixture.userCSRF, 400)
	deletion, _, _ := fixture.send("POST", "/account/deletion-request", map[string]any{"confirm_uid": fixture.uid}, fixture.loginCookies, fixture.userCSRF, 200)
	requestID := deletion["request"].(map[string]any)["id"].(string)

	if n, e := database.E.ID(fixture.u.ID).Count(new(model.User)); e != nil || n != 1 {
		t.Fatal("request deleted account before review", e)
	}

	fixture.admin("POST", data.StrConcat(
		"/users/",
		fixture.uid,
		"/deletion-requests/",
		requestID,
		"/review",
	), map[string]any{"decision": "approve", "confirm_uid": fixture.uid}, 200)

	if n, e := database.E.ID(fixture.u.ID).Count(new(model.User)); e != nil || n != 0 {
		t.Fatal("account retained", e)
	}

	if n, e := database.E.Where("target = ? AND event = ?", fixture.uid, "account.deleted").Count(new(model.Audit)); e != nil || n != 1 {
		t.Fatal("deletion audit not retained", e)
	}
}
