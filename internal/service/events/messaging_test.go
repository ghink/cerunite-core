package events

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"strconv"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"git.ghink.net/ghink/cerunite-core/internal/service/notify"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"go.gh.ink/toolbox/data"
)

// messageSMTP 无需外部邮件服务即可捕获完整的 SMTP 发送记录
func messageSMTP(t *testing.T, from string) (connector.Record, <-chan string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	messages := make(chan string, 16)
	go func() {
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			go captureSMTP(t, raw, messages)
		}
	}()
	_, portText, _ := net.SplitHostPort(listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	return testutil.Connector(t, "smtp", map[string]any{"host": "127.0.0.1", "port": port, "from": from, "tls": "starttls"}, map[string]string{}), messages
}

// captureSMTP 接受一封测试用的 SMTP 邮件，并记录邮件正文内容
func captureSMTP(t *testing.T, raw net.Conn, messages chan<- string) {
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(5 * time.Second))
	conn := textproto.NewConn(raw)
	conn.PrintfLine("220 localhost ESMTP")
	for {
		line, err := conn.ReadLine()
		if err != nil {
			return
		}
		switch {
		case strings.HasPrefix(line, "EHLO "), strings.HasPrefix(line, "HELO "):
			conn.PrintfLine("250 localhost")

		case strings.HasPrefix(line, "MAIL FROM:"), strings.HasPrefix(line, "RCPT TO:"):
			conn.PrintfLine("250 OK")
		case line == "DATA":
			conn.PrintfLine("354 Send data")
			body, err := conn.ReadDotBytes()
			if err != nil {
				t.Error(err)
				return
			}
			messages <- string(body)
			conn.PrintfLine("250 Accepted")
		case line == "QUIT":
			conn.PrintfLine("221 Bye")
			return
		default:
			t.Error("unexpected SMTP command")
			return
		}
	}
}

// testApplicationMessageDelivery 验证发送方的活跃性、签名以及模板的隔离性
func testApplicationMessageDelivery(t *testing.T) {
	ctx := context.Background()
	systemMail, systemInbox := messageSMTP(t, "system@example.test")
	appMail, appInbox := messageSMTP(t, "application@example.test")
	systemSMS := make(chan notify.SMS, 16)
	appSMS := make(chan notify.SMS, 16)
	gateway := func(inbox chan notify.SMS) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var v notify.SMS

			if err := json.NewDecoder(r.Body).Decode(&v); err != nil {
				t.Error(err)
			}
			inbox <- v
			w.WriteHeader(204)
		}))
	}
	systemServer, appServer := gateway(systemSMS), gateway(appSMS)
	defer systemServer.Close()
	defer appServer.Close()
	systemSender := testutil.Connector(t, "sms", map[string]any{"endpoint": systemServer.URL}, map[string]string{"signing_secret": "test-system-secret"})
	appSender := testutil.Connector(t, "sms", map[string]any{"endpoint": appServer.URL}, map[string]string{"signing_secret": "test-application-secret"})
	p := policy.Defaults()

	p.MessageRoutes = model.MessageRoutes{Email: map[string]string{"default": systemMail.ID}, SMS: map[string]string{"default": systemSender.ID}}
	p.SecurityNotifications = false
	p.SecurityNotificationsSMS = false
	storeMessageSettings(t, p)
	client := &model.Client{
		ID:        data.StrConcat("cu_", security.UID()),
		Name:      "Message application",
		Kind:      "public",
		Redirects: []string{"http://localhost:4088/callback"},
	}
	client.BeforeInsert()
	client.Branding.DisplayName = "Application brand"
	client.Messaging = model.ApplicationMessaging{Routes: model.MessageRoutes{Email: map[string]string{"default": appMail.ID},
		SMS: map[string]string{"default": appSender.ID}}, CodeMailTemplates: map[string]model.MailTemplate{"ja": {Subject: "Application verification",
		Body: "Application code {{code}} for {{brand}}"}}, SMSTemplates: policy.DefaultSMSTemplates()}
	client.Messaging.SMSTemplates["en"]["login"] = model.SMSTemplate{ID: "APP_LOGIN", SignName: "Application signature",
		Parameters: map[string]string{"otp": "code", "brand": "brand"}}

	if _, err := database.E.Insert(client); err != nil {
		t.Fatal(err)
	}
	appCtx := i18n.WithLocale(ctx, "en")
	if err := DeliverCode(appCtx, "person@example.test", "login", "123456", "", client.ID); err != nil {
		t.Fatal(err)
	}
	if body := receiveMail(t, appInbox); !strings.Contains(body, "Application code 123456 for Application brand") ||
		!strings.Contains(body, "application@example.test") {
		t.Fatal("application email content or sender lost")
	}
	if err := DeliverCode(appCtx, "+14155552671", "login", "234567", "", client.ID); err != nil {
		t.Fatal(err)
	}

	if sms := receiveSMS(t, appSMS); sms.TemplateID != "APP_LOGIN" || sms.SignName != "Application signature" ||
		sms.TemplateParameters["otp"] != "234567" || sms.TemplateParameters["brand"] != "Application brand" {
		t.Fatal("application SMS customisation lost")
	}
	if len(systemInbox) > 0 || len(systemSMS) > 0 {
		t.Fatal("application message sent through system channel")
	}
	if err := DeliverCode(ctx, "person@example.test", "login", "345678", "", ""); err != nil {
		t.Fatal(err)
	}

	if body := receiveMail(t, systemInbox); !strings.Contains(body, "345678") || strings.Contains(body, "Application code") {
		t.Fatal("system templates mutated")
	}
	// 如果未选择不同的发送方，则显式不可用覆盖操作会失败
	if _, err := database.E.Exec("UPDATE connectors SET enabled=false WHERE id IN (?,?)", appMail.ID, appSender.ID); err != nil {
		t.Fatal(err)
	}
	if DeliverCode(appCtx, "person@example.test", "login", "456789", "", client.ID) == nil || DeliverCode(appCtx, "+14155552671", "login",
		"456789", "", client.ID) == nil {
		t.Fatal("disabled application sender accepted")
	}
	if len(systemInbox) > 0 || len(systemSMS) > 0 {
		t.Fatal("unavailable application sender fell back")
	}
	requireCodeOutcomes(t, "email", appMail.ID, 0)
	requireCodeOutcomes(t, "sms", appSender.ID, 204)
	testPinnedMail(t, p, systemMail, appMail, systemInbox, appInbox)
}

// storeMessageSettings 持续保留投递集成测试的完整设置
func storeMessageSettings(t *testing.T, p policy.Settings) {
	t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = database.E.Exec("INSERT INTO instance_settings(key,value) VALUES('identity',?::jsonb) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value",
		string(raw)); err != nil {
		t.Fatal(err)
	}
}

// testPinnedMail 验证排队中的消息是否保留了创建时选定的发送方信息
func testPinnedMail(t *testing.T, p policy.Settings, original, replacement connector.Record, first, second <-chan string) {
	ctx := context.Background()
	tx := database.E.NewSession()
	defer tx.Close()
	if err := tx.Begin(); err != nil {
		t.Fatal(err)
	}
	if err := QueueMail(tx, Mail{Purpose: "login", To: "person@example.test", Subject: "Pinned sender", Body: "Queued original sender"}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	if _, err := database.E.Exec("UPDATE connectors SET enabled=true WHERE id=?", replacement.ID); err != nil {
		t.Fatal(err)
	}
	p.MessageRoutes.Email["default"] = replacement.ID
	storeMessageSettings(t, p)
	if err := Drain(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case body := <-first:
		if !strings.Contains(body, "Queued original sender") {
			t.Fatal("queued mail content changed")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("pinned sender did not receive mail")
	}
	if len(second) > 0 {
		t.Fatal("queued mail retargeted to replacement")
	}
}

// receiveMail 等待一个受限的本地 SMTP 投递
func receiveMail(t *testing.T, inbox <-chan string) string {
	t.Helper()
	select {
	case body := <-inbox:
		return body
	case <-time.After(2 * time.Second):
		t.Fatal("missing local email")
		return ""
	}
}

// receiveSMS 等待一次限定的本地短信投递
func receiveSMS(t *testing.T, inbox <-chan notify.SMS) notify.SMS {
	t.Helper()
	select {
	case message := <-inbox:
		return message
	case <-time.After(2 * time.Second):
		t.Fatal("missing local SMS")
		return notify.SMS{}
	}
}

// requireCodeOutcomes 检查邮件和短信的成功、失败结果均保留了连接器且未存储收件信息
func requireCodeOutcomes(t *testing.T, channel, connectorID string, acceptedStatus int) {
	t.Helper()
	var rows []struct {
		State, Payload       string
		Attempts, LastStatus int
	}
	err := database.E.Table("delivery_jobs").Select("state,payload::text AS payload,attempts,last_status").
		Where("kind=? AND payload->>'connector_id'=?", channel, connectorID).Asc("id").Find(&rows)
	if err != nil || len(rows) != 2 || rows[0].State != "delivered" || rows[0].LastStatus != acceptedStatus || rows[1].State != "failed" {
		t.Fatal("expected an accepted and a rejected delivery for the selected connector", channel, err)
	}

	for _, row := range rows {
		var fields map[string]string
		if json.Unmarshal([]byte(row.Payload), &fields) != nil || len(fields) != 2 ||
			fields["purpose"] != "login" || fields["connector_id"] != connectorID || row.Attempts != 1 {
			t.Fatal("verification history contains unexpected metadata", channel)
		}
	}
}

// TestAcceptedCodeSurvivesHistoryFailure 验证记录存储故障不会让已经发出的验证码失效
func TestAcceptedCodeSurvivesHistoryFailure(t *testing.T) {
	engine := outcomeFixture(t)
	_, inbox := messageSMTP(t, "sender@example.test")
	if _, err := engine.Exec("ALTER TABLE delivery_jobs RENAME TO unavailable_delivery_jobs"); err != nil {
		t.Fatal(err)
	}
	if err := DeliverCode(t.Context(), "recipient@example.test", "login", "246810", "", ""); err != nil {
		t.Fatal("history failure changed the delivery outcome", err)
	}
	if !strings.Contains(receiveMail(t, inbox), "246810") {
		t.Fatal("missing verification email")
	}
}

// TestUnassignedCodeRoute 不向未为该用途启用的渠道发送验证码
func TestUnassignedCodeRoute(t *testing.T) {
	engine := outcomeFixture(t)
	_, inbox := messageSMTP(t, "sender@example.test")
	testutil.ChangeIdentitySettings(t, engine, func(p *policy.Settings) {
		p.MessageRoutes.Email = nil
	})
	err := DeliverCode(t.Context(), "recipient@example.test", "reset", "135790", "", "")
	if !errors.Is(err, apperrors.ErrMailNotConfigured) || len(inbox) != 0 {
		t.Fatal("a sender outside the selected routes received the reset code", err)
	}
}
