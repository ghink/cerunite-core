package events

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"net/textproto"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/repository"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"go.gh.ink/toolbox/xfmt"
	"xorm.io/xorm"
)

// outcomeFixture 准备一个独立的数据库、开发配置和凭据密封功能
func outcomeFixture(t *testing.T) *xorm.Engine {
	t.Helper()
	engine := testutil.PostgreSQL(t)
	previous := database.E
	database.E = engine
	t.Cleanup(func() { database.E = previous })

	settings := `development: true
urls:
  api: http://localhost:8080
  account: http://localhost:3000
security:
  encryption_key: MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE=
  signing_key_file: unused.pem
  rp_id: localhost
`
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(settings), 0600); err != nil {
		t.Fatal(err)
	}

	if err := config.Load(path, nil); err != nil {
		t.Fatal(err)
	}
	if err := security.Init(config.Get().Security.EncryptionKey, 2); err != nil {
		t.Fatal(err)
	}
	return engine
}

// jobOutcome 读取存储的状态，尝试计算给定事件标识符对应的作业次数及结果
func jobOutcome(t *testing.T, engine *xorm.Engine, event string) (state string, attempts int, result string) {
	t.Helper()
	row := engine.DB().DB.QueryRow("SELECT state,attempts,last_result FROM delivery_jobs WHERE event_id=$1", event)
	if err := row.Scan(&state, &attempts, &result); err != nil {
		t.Fatal(err)
	}
	return state, attempts, result
}

// TestDeliverySchedulerInterruption 在工作协程中断后保留最后一次尝试
func TestDeliverySchedulerInterruption(t *testing.T) {
	for _, tc := range []struct {
		mode, state, result string
		attempts            int
		called              bool
	}{
		{"before dispatch", "pending", "http_5xx", 7, false},
		{"during dispatch", "pending", "http_5xx", 7, true},
		{"accepted", "delivered", "accepted", 8, true},
		{"attempt timeout", "failed", "timeout", 8, true},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			engine := outcomeFixture(t)
			const event = "interrupted-mail"
			const insert = "INSERT INTO delivery_jobs(kind,event_id,payload,attempts,last_result) VALUES('email',?,'{}',7,'http_5xx')"
			if _, err := engine.Exec(insert, event); err != nil {
				t.Fatal(err)
			}

			called := attemptInterruptedDelivery(t, tc.mode)
			state, attempts, result := jobOutcome(t, engine, event)
			if state != tc.state || attempts != tc.attempts || result != tc.result || called != tc.called {
				t.Fatal("unexpected delivery outcome", state, attempts, result, called)
			}
		})
	}
}

// attemptInterruptedDelivery 模拟调度器或接收方结束一个租用的尝试
func attemptInterruptedDelivery(t *testing.T, mode string) bool {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	j, err := claim(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	if mode == "before dispatch" {
		cancel()
	}

	called := false
	err = deliverJob(ctx, j, func(attemptCtx context.Context, _ *job) (int, error) {
		called = true
		if mode == "attempt timeout" {
			return 0, context.DeadlineExceeded
		}
		cancel()
		if mode == "accepted" {
			return 200, nil
		}
		return 0, attemptCtx.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	return called
}

// queueFixtureMail 通过默认发送方排队发送一封普通电子邮件，并返回其事件标识符
func queueFixtureMail(t *testing.T, engine *xorm.Engine, to string) string {
	t.Helper()
	tx := engine.NewSession()
	defer tx.Close()
	if err := tx.Begin(); err != nil {
		t.Fatal(err)
	}
	if err := QueueMail(tx, Mail{Purpose: "login", To: to, Subject: "Fixture", Body: "Fixture body"}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	var event string
	if err := engine.DB().DB.QueryRow("SELECT event_id FROM delivery_jobs ORDER BY id DESC LIMIT 1").Scan(&event); err != nil {
		t.Fatal(err)
	}
	return event
}

// refusingSMTP 启动一个邮件服务器，该服务器会向所有接收方发送给定的回复
func refusingSMTP(t *testing.T, reply string) connector.Record {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })

	go func() {
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			go refuseRecipients(raw, reply)
		}
	}()

	_, portText, _ := net.SplitHostPort(listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	values := map[string]any{"host": "127.0.0.1", "port": port, "from": "sender@example.test", "tls": "starttls"}
	return testutil.Connector(t, "smtp", values, map[string]string{})
}

// refuseRecipients 负责处理一个 SMTP 会话，接受发送方，并拒绝每个接收方
func refuseRecipients(raw net.Conn, reply string) {
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	conn := textproto.NewConn(raw)
	_ = conn.PrintfLine("220 localhost ESMTP")

	for {
		line, err := conn.ReadLine()
		if err != nil {
			return
		}
		switch {
		case strings.HasPrefix(line, "RCPT TO:"):
			_ = conn.PrintfLine("%s", reply)
		case line == "QUIT":
			_ = conn.PrintfLine("221 Bye")
			return
		default:
			_ = conn.PrintfLine("250 OK")
		}
	}
}

// TestPermanentMailRefusalFailsWithoutRetry 在服务器繁忙时，检查被拒绝的接收方是否不会被再次发送
func TestPermanentMailRefusalFailsWithoutRetry(t *testing.T) {
	engine := outcomeFixture(t)
	refusingSMTP(t, "550 No such user here")
	refused := queueFixtureMail(t, engine, "absent@example.test")
	if err := DrainMessages(context.Background()); err != nil {
		t.Fatal(err)
	}
	if state, attempts, result := jobOutcome(t, engine, refused); state != "failed" || attempts != 1 || result != "smtp_rejected" {
		t.Fatal("permanently refused mail was kept for another attempt", state, attempts, result)
	}

	// 检查一个临时的拒绝，保持其重试计划
	refusingSMTP(t, "451 Try again later")
	deferred := queueFixtureMail(t, engine, "busy@example.test")
	if err := DrainMessages(context.Background()); err != nil {
		t.Fatal(err)
	}
	if state, attempts, result := jobOutcome(t, engine, deferred); state != "pending" || attempts != 1 || result != "smtp_rejected" {
		t.Fatal("temporarily refused mail lost its retry", state, attempts, result)
	}
	const schedule = "SELECT next_attempt_at = updated_at + interval '60 seconds' FROM delivery_jobs WHERE event_id=$1"
	var onSchedule bool
	if err := engine.DB().DB.QueryRowContext(t.Context(), schedule, deferred).Scan(&onSchedule); err != nil || !onSchedule {
		t.Fatal("first retry did not start sixty seconds after the database recorded the outcome", err)
	}
}

// TestDisabledSenderFailsQueuedMailWithoutRetry 尝试发送绑定到禁用发送方的邮件时，首次尝试就失败了
func TestDisabledSenderFailsQueuedMailWithoutRetry(t *testing.T) {
	engine := outcomeFixture(t)
	sender, inbox := messageSMTP(t, "sender@example.test")
	event := queueFixtureMail(t, engine, "person@example.test")
	if _, err := engine.Exec("UPDATE connectors SET enabled=false WHERE id=?", sender.ID); err != nil {
		t.Fatal(err)
	}

	if err := DrainMessages(context.Background()); err != nil {
		t.Fatalf("draining queued mail for a disabled sender: %+v", apperrors.Describe(err))
	}
	if state, attempts, result := jobOutcome(t, engine, event); state != "failed" || attempts != 1 || result != "rejected" {
		t.Fatal("mail for a disabled sender was kept for another attempt", state, attempts, result)
	}
	if len(inbox) != 0 {
		t.Fatal("disabled sender delivered mail")
	}
}

// webhookReceiver 启动一个接收器来计数请求，并将其注册为 Webhook 连接器
func webhookReceiver(t *testing.T, secret string) (connector.Record, *atomic.Int32) {
	t.Helper()
	requests := new(atomic.Int32)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	values := map[string]any{"endpoint": server.URL, "events": []any{"*"}}
	return testutil.Connector(t, "webhook", values, map[string]string{"signing_secret": secret}), requests
}

// queueFixtureEvent 为连接器插入一个待处理的 Webhook 任务
func queueFixtureEvent(t *testing.T, engine *xorm.Engine, endpoint, event string) {
	t.Helper()
	if _, err := engine.Exec("INSERT INTO delivery_jobs(kind,endpoint_id,event_id,payload) VALUES('webhook',?,?,'{}')", endpoint, event); err != nil {
		t.Fatal(err)
	}
}

// TestDisabledWebhookEventsAreCancelledNotReplayed 检查是否禁用了未发送的事件，并且启用时不会发送任何此类事件
func TestDisabledWebhookEventsAreCancelledNotReplayed(t *testing.T) {
	engine := outcomeFixture(t)
	paused, pausedRequests := webhookReceiver(t, "fixture-signing-secret")
	active, activeRequests := webhookReceiver(t, "fixture-signing-secret")
	queueFixtureEvent(t, engine, paused.ID, "paused-pending")
	queueFixtureEvent(t, engine, paused.ID, "paused-abandoned")
	queueFixtureEvent(t, engine, active.ID, "active-pending")
	abandoned := "UPDATE delivery_jobs SET state='processing',attempts=1,lease_until=now()-interval '1 minute',lease_token='x' WHERE event_id=?"
	if _, err := engine.Exec(abandoned, "paused-abandoned"); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Exec("UPDATE connectors SET enabled=false WHERE id=?", paused.ID); err != nil {
		t.Fatal(err)
	}

	// 当一个目标被禁用时，进行排水操作
	if err := DrainWebhooks(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, event := range []string{"paused-pending", "paused-abandoned"} {
		if state, _, result := jobOutcome(t, engine, event); state != "failed" || result != "cancelled" {
			t.Fatal("event of a disabled destination stayed queued", event, state, result)
		}
	}
	if state, attempts, _ := jobOutcome(t, engine, "active-pending"); state != "delivered" || attempts != 1 || activeRequests.Load() != 1 {
		t.Fatal("event of an enabled destination was not delivered", state, attempts)
	}

	// 再次启用目标，并要求不进行任何重放操作
	if _, err := engine.Exec("UPDATE connectors SET enabled=true WHERE id=?", paused.ID); err != nil {
		t.Fatal(err)
	}
	if err := DrainWebhooks(context.Background()); err != nil {
		t.Fatal(err)
	}
	if pausedRequests.Load() != 0 {
		t.Fatal("stale events were sent after the destination was enabled again")
	}
}

// TestWebhookWithoutUsableSecretIsNeverSent 验证一个无符号或弱符号的事件，该事件不会离开实例
func TestWebhookWithoutUsableSecretIsNeverSent(t *testing.T) {
	engine := outcomeFixture(t)
	for index, secret := range []string{"", "short"} {
		receiver, requests := webhookReceiver(t, secret)
		event := xfmt.Sprintf("unsigned-%d", index)
		queueFixtureEvent(t, engine, receiver.ID, event)
		if err := DrainWebhooks(context.Background()); err != nil {
			t.Fatal(err)
		}
		if state, attempts, result := jobOutcome(t, engine, event); state != "failed" || attempts != 1 || result != "rejected" || requests.Load() != 0 {
			t.Fatal("event was sent or retried without a usable signing secret", state, attempts, result)
		}
	}
}

// TestUnknownJobKindsAreLeftForAVersionThatKnowsThem 验证两类工作协程都会跳过尚未注册发送方的任务类型
func TestUnknownJobKindsAreLeftForAVersionThatKnowsThem(t *testing.T) {
	engine := outcomeFixture(t)
	statements := []string{
		"ALTER TABLE delivery_jobs DROP CONSTRAINT delivery_jobs_kind_check",
		"INSERT INTO delivery_jobs(kind,event_id,payload) VALUES('push','future-kind','{}')",
	}
	for _, statement := range statements {
		if _, err := engine.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}

	if err := Drain(context.Background()); err != nil {
		t.Fatal(err)
	}
	if state, attempts, result := jobOutcome(t, engine, "future-kind"); state != "pending" || attempts != 0 || result != "" {
		t.Fatal("job of an unknown kind was claimed", state, attempts, result)
	}
}

// TestSecurityNoticeMailIsReadableAndUsesTheRecipientZone 在审计触发时发出通知
func TestSecurityNoticeMailIsReadableAndUsesTheRecipientZone(t *testing.T) {
	engine := outcomeFixture(t)
	sender, inbox := messageSMTP(t, "security@example.test")
	p := policy.Defaults()
	p.MessageRoutes.Email["default"] = sender.ID
	p.SecurityNotifications = true
	storeMessageSettings(t, p)

	uid := security.UID()
	insert := "INSERT INTO users(id,uid,email,profile) VALUES(?,?,'holder@example.test','{\"locale\":\"en\",\"zoneinfo\":\"Asia/Shanghai\"}')"
	if _, err := engine.Exec(insert, security.UUID(), uid); err != nil {
		t.Fatal(err)
	}
	if err := database.TransactSQL(t.Context(), engine.DB().DB, nil, func(tx database.Transaction) error {
		return repository.WriteAudit(t.Context(), tx, &model.Audit{Actor: uid, Target: uid, Event: "account.password_change"})
	}); err != nil {
		t.Fatal(err)
	}

	// 检查已记录的接收方区域中的排队通知
	var zone string
	query := "SELECT payload->>'zoneinfo' FROM delivery_jobs WHERE kind='security'"
	if err := engine.DB().DB.QueryRow(query).Scan(&zone); err != nil || zone != "Asia/Shanghai" {
		t.Fatal("queued notice did not record the recipient's zone", zone, err)
	}
	if err := DrainMessages(context.Background()); err != nil {
		t.Fatal(err)
	}

	// 检查传递的消息是否可读，并且不包含内部标识符
	message, err := mail.ReadMessage(strings.NewReader(receiveMail(t, inbox)))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(message.Body)
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	if !strings.Contains(body, "Your password was changed") || !strings.Contains(body, "(UTC+08:00)") {
		t.Fatal("notice lacks its description or the recipient's zone", body)
	}
	if strings.Contains(body, uid) || strings.Contains(body, "account.password_change") || strings.Contains(body, "Z\n") {
		t.Fatal("notice shows an internal identifier or a raw timestamp", body)
	}
	if _, err = message.Header.Date(); err != nil || message.Header.Get("Message-ID") == "" {
		t.Fatal("notice lacks its Date or Message-ID header", err)
	}
}
