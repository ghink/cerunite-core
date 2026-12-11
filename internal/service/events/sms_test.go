package events

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"xorm.io/xorm"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"git.ghink.net/ghink/cerunite-core/internal/service/notify"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"git.ghink.net/ghink/cerunite-core/internal/testutil/testenv"
	"go.gh.ink/toolbox/data"
)

// noticeTimeForm 将紧凑的本地时间与安全短信参数中使用的指定区域进行匹配
var noticeTimeForm = regexp.MustCompile(`^\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC([+-]\d{2}:\d{2})?$`)

// TestSecuritySMSOutbox 验证安全短信的发件箱
func TestSecuritySMSOutbox(t *testing.T) {
	fixture := newSecuritySMSFixture(t)
	fixture.verifyCodeMessages(t)
	u := fixture.verifyAuditTransactions(t)
	first := fixture.verifySnapshots(t, u)
	fixture.verifyRetries(t, first)
	message := fixture.verifyExplicitRollback(t)
	fixture.verifyErrorClassification(t, &message)
	fixture.verifyLeaseRecovery(t, message)
	fixture.verifyPinnedConnector(t, message)
	fixture.verifyCloudConnectors(t)

	t.Run("application delivery", testApplicationMessageDelivery)
}

// securitySMSFixture 持有隔离的队列和已签名的提供方端点
type securitySMSFixture struct {
	engine     *xorm.Engine
	ctx        context.Context
	status     atomic.Int32
	redirected atomic.Int32
	received   chan notify.SMS
	endpoint   string
	settings   policy.Settings
	oldPhone   string
	newPhone   string
}

// securitySMSDatabase 准备一个隔离的迁移数据库以进行发件箱测试
func securitySMSDatabase(t *testing.T) *xorm.Engine {
	t.Helper()
	dsn := os.Getenv("CERUNITE_TEST_POSTGRES")
	if dsn == "" {
		testenv.Unavailable(t, "set CERUNITE_TEST_POSTGRES for PostgreSQL integration tests")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	// 在打开测试数据引擎之前，先创建一个临时数据库模式
	schema := data.StrConcat("cerunite_sms_", security.UID())
	if _, err = db.Exec(data.StrConcat("CREATE SCHEMA ", schema)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Exec(data.StrConcat("DROP SCHEMA ", schema, " CASCADE")) })

	separator := "?"
	if strings.Contains(dsn, "?") {
		separator = "&"
	}
	engine, err := database.Open(data.StrConcat(dsn, separator, "search_path=", schema, "&timezone=UTC"))
	if err != nil {
		t.Fatal(err)
	}
	engine.SetTZDatabase(time.UTC)
	engine.SetTZLocation(time.UTC)
	t.Cleanup(func() { engine.Close() })
	database.E = engine
	t.Cleanup(func() { database.E = nil })
	if err = database.Migrate(engine); err != nil {
		t.Fatal(err)
	}
	return engine
}

// newSecuritySMSFixture 启动提供方端点并配置消息路由
func newSecuritySMSFixture(t *testing.T) *securitySMSFixture {
	t.Helper()
	fixture := &securitySMSFixture{
		engine: securitySMSDatabase(t), ctx: context.Background(), received: make(chan notify.SMS, 64),
		oldPhone: "+14155552671", newPhone: "+14155552672",
	}
	fixture.status.Store(503)
	redirectServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fixture.redirected.Add(1)
		w.WriteHeader(200)
	}))
	t.Cleanup(redirectServer.Close)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fixture.serve(t, redirectServer.URL, w, r)
	}))
	t.Cleanup(server.Close)
	fixture.endpoint = server.URL
	fixture.configure(t)
	return fixture
}

// receive 在测试数据设定的截止时间内，等待记录到的提供方请求
func (fixture *securitySMSFixture) receive(t *testing.T) notify.SMS {
	t.Helper()
	select {
	case m := <-fixture.received:
		return m
	case <-time.After(2 * time.Second):
		t.Fatal("missing SMS request")
		return notify.SMS{}
	}
}

// serve 验证已签名的提供方信封，并记录投递尝试
func (fixture *securitySMSFixture) serve(t *testing.T, redirectURL string, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 32769))
	mac := hmac.New(sha256.New, []byte("sms-test-signing-secret"))
	mac.Write([]byte(data.StrConcat(r.Header.Get("X-Cerunite-Timestamp"), ".")))
	mac.Write(raw)
	if r.Header.Get("Authorization") != "Bearer sms-test-bearer" ||
		!hmac.Equal([]byte(r.Header.Get("X-Cerunite-Signature")), []byte(data.StrConcat("sha256=", hex.EncodeToString(mac.Sum(nil))))) {
		t.Error("SMS request signature or credentials mismatch")
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields["type"] != nil || fields["payload"] != nil {
		t.Error("SMS request contains unsupported fields")
	}
	var message notify.SMS
	if json.Unmarshal(raw, &message) != nil || message.ID != r.Header.Get("X-Cerunite-Event-ID") {
		t.Error("invalid signed SMS envelope")
	}

	fixture.received <- message
	if fixture.status.Load() == 302 {
		w.Header().Set("Location", redirectURL)
	}
	w.WriteHeader(int(fixture.status.Load()))
	_, _ = w.Write([]byte("private provider response; never expose"))
}

// configure 安装加密密钥、提供方路由以及特定于地区的模板
func (fixture *securitySMSFixture) configure(t *testing.T) {
	t.Helper()
	cfg := `development: true
urls:
  api: http://localhost:8080
  account: http://localhost:3000
security:
  encryption_key: MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE=
  signing_key_file: unused.pem
  rp_id: localhost`

	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	if err := config.Load(path, nil); err != nil {
		t.Fatal(err)
	}
	if err := security.Init(config.Get().Security.EncryptionKey, 2); err != nil {
		t.Fatal(err)
	}

	// 配置两种通知语言的批准提供方模板
	sender := testutil.Connector(t, "sms", map[string]any{"endpoint": fixture.endpoint}, map[string]string{
		"authentication_header": "Bearer sms-test-bearer", "signing_secret": "sms-test-signing-secret",
	})
	fixture.settings = policy.Defaults()
	fixture.settings.MessageRoutes.SMS["default"] = sender.ID
	fixture.settings.BrandName = "Old brand {{code}}"
	fixture.settings.SecurityNotificationsSMS = true
	fixture.settings.SMSTemplates["en"]["login"] = model.SMSTemplate{
		ID: "SMS_LOGIN", SignName: "Approved login", Parameters: map[string]string{"otp": "code", "ttl": "minutes", "brand_label": "brand"},
	}
	fixture.settings.SMSTemplates["en"]["security"] = model.SMSTemplate{
		ID: "SMS_EN", SignName: "EN-sign", Parameters: map[string]string{"description": "message", "when": "time", "brand_label": "brand"},
		ParameterOrder: []string{"description", "brand_label", "when"},
	}
	fixture.settings.SMSTemplates["zh-CN"]["security"] = model.SMSTemplate{
		ID: "SMS_ZH", SignName: "中文签名", Parameters: map[string]string{"change": "event", "brand_label": "brand"},
	}

	raw, _ := json.Marshal(fixture.settings)
	insert := "INSERT INTO instance_settings(key,value) VALUES('identity',CAST(? AS jsonb)) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value"
	if _, err := fixture.engine.Exec(insert, string(raw)); err != nil {
		t.Fatal(err)
	}
}

// verifyCodeMessages 验证登录参数，并拒绝未知目的请求
func (fixture *securitySMSFixture) verifyCodeMessages(t *testing.T) {
	t.Helper()
	fixture.status.Store(204)
	if err := DeliverCode(i18n.WithLocale(fixture.ctx, "en"), fixture.oldPhone, "login", "123456", "127.0.0.1", ""); err != nil {
		t.Fatal(err)
	}
	codeMessage := fixture.receive(t)
	if codeMessage.Purpose != "login" || codeMessage.TemplateParameters["otp"] != "123456" || codeMessage.TemplateParameters["ttl"] != "10" ||
		codeMessage.TemplateID != "SMS_LOGIN" || codeMessage.Locale != "en" || codeMessage.TemplateParameters["brand_label"] != fixture.settings.BrandName {
		t.Fatal("SMS purpose or approved provider parameters changed")
	}
	if err := DeliverCode(fixture.ctx, fixture.oldPhone, "unknown", "123456", "", ""); err == nil || len(fixture.received) != 0 {
		t.Fatal("unsupported purpose sent an SMS")
	}
	fixture.status.Store(503)
}

// verifyAuditTransactions 检查旧的和新的联系信息的回滚和提交通知
func (fixture *securitySMSFixture) verifyAuditTransactions(t *testing.T) *model.User {
	t.Helper()
	u := &model.User{ID: security.UUID(), UID: security.UID(), Phone: &fixture.oldPhone, Profile: map[string]any{"locale": "en-GB"}}
	if _, err := fixture.engine.Insert(u); err != nil {
		t.Fatal(err)
	}

	// 一起回滚审计和旧号码通知
	tx := fixture.engine.NewSession()
	defer tx.Close()
	if err := tx.Begin(); err != nil {
		t.Fatal(err)
	}
	passwordChanged := repository.AuditRecord(fixture.ctx, u.UID, u.UID, "account.password_change", "127.0.0.1")
	if err := repository.WriteAudit(fixture.ctx, database.TransactionOf(tx), passwordChanged); err != nil {
		t.Fatal(err)
	}
	updated := *u
	updated.Phone = &fixture.newPhone
	if err := repository.UpdateUserProfile(fixture.ctx, tx, u, &updated, "phone"); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}

	var count int
	if err := fixture.engine.DB().QueryRow("SELECT count(*) FROM delivery_jobs WHERE kind IN ('security','security_sms')").Scan(&count); err != nil || count != 0 {
		t.Fatal("notification escaped rollback", err, count)
	}

	// 提交联系人变更及其已接受的安全通知
	tx = fixture.engine.NewSession()
	defer tx.Close()
	if err := tx.Begin(); err != nil {
		t.Fatal(err)
	}
	passwordChanged = repository.AuditRecord(fixture.ctx, u.UID, u.UID, "account.password_change", "127.0.0.1")
	if err := repository.WriteAudit(fixture.ctx, database.TransactionOf(tx), passwordChanged); err != nil {
		t.Fatal(err)
	}
	updated.Profile = map[string]any{"locale": "zh-CN"}
	if err := repository.UpdateUserProfile(fixture.ctx, tx, u, &updated, "phone", "profile"); err != nil {
		t.Fatal(err)
	}
	contactChanged := repository.AuditRecord(fixture.ctx, u.UID, u.UID, "account.contact_change", "127.0.0.1")
	if err := repository.WriteAudit(fixture.ctx, database.TransactionOf(tx), contactChanged); err != nil {
		t.Fatal(err)
	}

	failedAudit := repository.AuditRecord(fixture.ctx, u.UID, u.UID, "account.password_change", "127.0.0.1")
	failedAudit.Outcome = "failure"
	if _, err := tx.Insert(failedAudit); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := fixture.engine.DB().QueryRow("SELECT count(*) FROM delivery_jobs WHERE kind='security_sms'").Scan(&count); err != nil || count != 3 {
		t.Fatal("missing or spurious security notices", err, count)
	}
	return u
}

// verifySnapshots 在账号删除后，验证已接受的联系人、地区设置和模板快照
func (fixture *securitySMSFixture) verifySnapshots(t *testing.T, u *model.User) []notify.SMS {
	t.Helper()
	if _, err := fixture.engine.Exec(`UPDATE instance_settings SET value='{}'::jsonb`); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.engine.ID(u.ID).Delete(new(model.User)); err != nil {
		t.Fatal(err)
	}
	if err := Drain(fixture.ctx); err != nil {
		t.Fatal(err)
	}

	// 在更改设置并删除原始接收方后，检查快照
	first := []notify.SMS{fixture.receive(t), fixture.receive(t), fixture.receive(t)}
	if first[0].To != fixture.oldPhone || first[1].To != fixture.oldPhone || first[2].To != fixture.newPhone ||
		first[0].TemplateID != "SMS_EN" || first[1].Locale != "en" || first[2].TemplateID != "SMS_ZH" || first[2].Locale != "zh-CN" {
		t.Fatal("historical contact/template/locale lost", first)
	}
	if len(first[0].ParameterOrder) != 3 || first[0].ParameterOrder[0] != "description" || first[0].ParameterOrder[1] != "brand_label" {
		t.Fatal("queued parameter order was not snapshotted")
	}

	for _, m := range first {
		if m.Purpose != "security" || m.TemplateParameters["brand_label"] != fixture.settings.BrandName || m.TemplateParameters["code"] != "" {
			t.Fatal("invalid security payload", m)
		}
		if value := m.TemplateParameters["when"]; value != "" {
			if !noticeTimeForm.MatchString(value) {
				t.Fatal("security notice time does not state a readable local time with its zone", value)
			}
		}
		if strings.Contains(m.TemplateParameters["description"], "http") {
			t.Fatal("security notice contained a link")
		}
	}

	rows, err := fixture.engine.QueryString("SELECT state,attempts,last_status,last_result FROM delivery_jobs WHERE kind='security_sms' ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r["state"] != "pending" || r["attempts"] != "1" || r["last_status"] != "503" || r["last_result"] != "http_5xx" {
			t.Fatal(r)
		}
	}
	return first
}

// verifyRetries 在成功投递后，验证身份并重定向载载荷
func (fixture *securitySMSFixture) verifyRetries(t *testing.T, first []notify.SMS) {
	t.Helper()
	var count int
	fixture.status.Store(200)
	if _, err := fixture.engine.Exec("UPDATE delivery_jobs SET next_attempt_at=now() WHERE kind='security_sms'"); err != nil {
		t.Fatal(err)
	}
	if err := Drain(fixture.ctx); err != nil {
		t.Fatal(err)
	}
	for _, previous := range first {
		again := fixture.receive(t)
		if again.ID != previous.ID || again.TemplateID != previous.TemplateID || again.To != previous.To {
			t.Fatal("retry changed id or snapshot")
		}
	}

	query := "SELECT count(*) FROM delivery_jobs WHERE state='delivered' AND last_result='accepted' AND payload='{}'::jsonb AND attempts=2"
	if err := fixture.engine.DB().QueryRow(query).Scan(&count); err != nil || count != 3 {
		t.Fatal("successful SMS payload not scrubbed", err, count)
	}
}

// verifyExplicitRollback 验证加密的明确工作和事务回滚操作
func (fixture *securitySMSFixture) verifyExplicitRollback(t *testing.T) notify.SMS {
	t.Helper()
	var count int
	message, err := notify.SecuritySMS(
		fixture.settings, fixture.settings.MessageRoutes.SMS["default"], "en", fixture.oldPhone,
		"admin.sms_notification_test", time.Now(), time.UTC,
	)
	if err != nil {
		t.Fatal(err)
	}

	// 在回滚之前，先检查排队的目标是否已被加密
	tx := fixture.engine.NewSession()
	defer tx.Close()
	if err := tx.Begin(); err != nil {
		t.Fatal(err)
	}
	if err := QueueSMS(tx, message); err != nil {
		t.Fatal(err)
	}
	values, err := tx.QueryString("SELECT payload::text AS raw FROM delivery_jobs WHERE event_id=?", message.ID)
	if err != nil || len(values) != 1 || strings.Contains(values[0]["raw"], fixture.oldPhone) || !strings.Contains(values[0]["raw"], "sealed") {
		t.Fatal("test destination not encrypted", err)
	}

	// 验证该范围内的投递在回滚操作下仍能正常进行
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := fixture.engine.DB().QueryRow("SELECT count(*) FROM delivery_jobs WHERE event_id=$1", message.ID).Scan(&count); err != nil || count != 0 {
		t.Fatal("test job escaped rollback", err, count)
	}
	return message
}

// verifyErrorClassification 验证临时响应、永久响应和重定向响应
func (fixture *securitySMSFixture) verifyErrorClassification(t *testing.T, message *notify.SMS) {
	t.Helper()
	for _, code := range []int32{429, 400, 302} {
		fixture.status.Store(code)
		message.ID = security.Token()
		tx := fixture.engine.NewSession()
		if err := tx.Begin(); err != nil {
			t.Fatal(err)
		}
		if err := QueueSMS(tx, *message); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		tx.Close()

		if err := Drain(fixture.ctx); err != nil {
			t.Fatal(err)
		}
		fixture.receive(t)
		var state string
		if err := fixture.engine.DB().QueryRow("SELECT state FROM delivery_jobs WHERE event_id=$1", message.ID).Scan(&state); err != nil {
			t.Fatal(err)
		}
		want := "failed"
		if code == 429 {
			want = "pending"
		}
		if state != want {
			t.Fatal("wrong retry classification", code, state)
		}
	}

	if fixture.redirected.Load() != 0 {
		t.Fatal("SMS followed a redirect")
	}
}

// verifyLeaseRecovery 在租约过期后，检查投递尝试限制
func (fixture *securitySMSFixture) verifyLeaseRecovery(t *testing.T, message notify.SMS) {
	t.Helper()
	var count int
	update := "UPDATE delivery_jobs SET state='processing',attempts=8,lease_until=now()-interval '1 second' WHERE event_id=?"
	if _, err := fixture.engine.Exec(update, message.ID); err != nil {
		t.Fatal(err)
	}
	if err := Drain(fixture.ctx); err != nil {
		t.Fatal(err)
	}
	if len(fixture.received) != 0 {
		t.Fatal("ninth SMS sent after lease recovery")
	}
	query := "SELECT count(*) FROM delivery_jobs WHERE event_id=$1 AND state='failed' AND attempts=8"
	if err := fixture.engine.DB().QueryRow(query, message.ID).Scan(&count); err != nil || count != 1 {
		t.Fatal("attempt limit not retained", err, count)
	}
}

// verifyPinnedConnector 验证排队中的消息是否保留了其原始连接器
func (fixture *securitySMSFixture) verifyPinnedConnector(t *testing.T, message notify.SMS) {
	t.Helper()
	var count int
	fixture.status.Store(200)
	message.ID = security.Token()
	tx := fixture.engine.NewSession()
	if err := tx.Begin(); err != nil {
		t.Fatal(err)
	}
	if err := QueueSMS(tx, message); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	tx.Close()

	if _, err := fixture.engine.Exec("UPDATE connectors SET enabled=false WHERE capability='sms'"); err != nil {
		t.Fatal(err)
	}
	replacement := testutil.Connector(t, "sms", map[string]any{"endpoint": fixture.endpoint}, map[string]string{
		"authentication_header": "Bearer sms-test-bearer", "signing_secret": "sms-test-signing-secret",
	})
	if err := Drain(fixture.ctx); err != nil {
		t.Fatal(err)
	}
	if len(fixture.received) != 0 {
		t.Fatal("queued message was retargeted to replacement connector")
	}
	query := "SELECT count(*) FROM delivery_jobs WHERE event_id=$1 AND state='failed' AND attempts=1"
	if err := fixture.engine.DB().QueryRow(query, message.ID).Scan(&count); err != nil || count != 1 {
		t.Fatal("unavailable pinned connector was retried", err, count)
	}
	if _, err := fixture.engine.Exec("UPDATE connectors SET enabled=false WHERE id=?", replacement.ID); err != nil {
		t.Fatal(err)
	}
}

// verifyCloudConnectors 验证提供方查找、凭据解密以及禁用连接器
func (fixture *securitySMSFixture) verifyCloudConnectors(t *testing.T) {
	t.Helper()
	for _, f := range []struct {
		kind    string
		values  map[string]any
		secrets map[string]string
	}{
		{"sms_aliyun", map[string]any{}, map[string]string{"access_key": "id", "secret_key": "secret"}},
		{"sms_qcloud", map[string]any{"sms_app_id": "12345"}, map[string]string{"secret_id": "id", "secret_key": "secret"}},
		{"sms_bce", map[string]any{}, map[string]string{"access_key": "id", "secret_key": "secret"}},
		{"sms_ucloud", map[string]any{"project_id": "project"}, map[string]string{"public_access_key": "id", "private_access_key": "secret"}},
		{"sms_volc", map[string]any{"sms_account": "account"}, map[string]string{"access_key": "id", "secret_key": "secret"}},
	} {
		r := testutil.Connector(t, f.kind, f.values, f.secrets)
		cfg, e := connector.SMSFor(fixture.ctx, "")
		if e != nil || cfg.ID != r.ID || cfg.Kind != f.kind || len(cfg.Credentials) == 0 {
			t.Fatal("cloud connector lookup", f.kind, e)
		}
		if f.kind == "sms_bce" && cfg.Credentials["endpoint"] != "https://sms.bj.baidubce.com" {
			t.Fatal("BCE endpoint must use HTTPS")
		}

		if _, err := fixture.engine.Exec("UPDATE connectors SET enabled=false WHERE id=?", r.ID); err != nil {
			t.Fatal(err)
		}
		if _, e = connector.SMSFor(fixture.ctx, r.ID); e == nil {
			t.Fatal("disabled connector remained usable")
		}
	}
}
