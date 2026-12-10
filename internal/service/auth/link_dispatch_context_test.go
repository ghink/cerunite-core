package auth

import (
	"context"
	"errors"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/events"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"go.gh.ink/json"
)

// TestLinkRequestPreservesApplication 保留可信的应用、语言、发送方和浏览器上下文
func TestLinkRequestPreservesApplication(t *testing.T) {
	user := newLinkDispatchFixture(t)
	sender := testutil.Connector(t, "smtp", map[string]any{"host": "127.0.0.1", "port": 2526, "from": "application@example.test", "tls": "starttls"}, nil)
	client := &model.Client{ID: security.Token(), Name: "Queued application", Kind: "public", Redirects: []string{"http://localhost/callback"},
		Branding: model.ApplicationBranding{
			DisplayName: "Queued brand",
		}, Messaging: model.ApplicationMessaging{Routes: model.MessageRoutes{Email: map[string]string{"login": sender.ID}}}}

	if _, err := database.E.Insert(client); err != nil {
		t.Fatal(err)
	}

	id := queueLinkFixture(t, *user.Email, "login")
	editLinkRequest(t, id, func(request *linkRequest) {
		request.Audit.ClientID = client.ID
		request.RequestID = "pending-authorisation"
		request.Locale = "en"
	})

	if err := DrainLinkRequests(context.Background()); err != nil {
		t.Fatal(err)
	}

	var link OneTimeLink

	if found, err := database.E.Get(&link); err != nil || !found || link.RequestID != "pending-authorisation" {
		t.Fatal("queued link lost the authorisation request", err)
	}

	// 检查已提交的路由和审计上下文，同时不暴露链接令牌
	var source, raw string

	if err := database.E.DB().QueryRow("SELECT client_id FROM audits WHERE event='auth.link_requested'").Scan(&source); err != nil || source != client.ID {
		t.Fatal("queued link lost trusted application audit context", err)
	}

	if err := database.E.DB().QueryRow("SELECT payload FROM delivery_jobs WHERE kind='email'").Scan(&raw); err != nil {
		t.Fatal(err)
	}

	var envelope struct{ Sealed string }

	if err := json.Unmarshal([]byte(raw), &envelope); err != nil {
		t.Fatal(err)
	}

	opened, err := security.Open(envelope.Sealed)

	if err != nil {
		t.Fatal(err)
	}

	var mail events.Mail

	if err = json.Unmarshal(
		[]byte(opened),
		&mail,
	); err != nil || mail.ConnectorID != sender.ID || !strings.Contains(mail.Subject, "Queued brand") || strings.Contains(mail.Subject, "登录") {
		t.Fatal("queued link lost application routing, branding or language", err)
	}
}

// TestLinkRequestRechecksApplication 拒绝一个被禁用的应用，除非有部分链接或审计记录
func TestLinkRequestRechecksApplication(t *testing.T) {
	user := newLinkDispatchFixture(t)
	client := &model.Client{ID: security.Token(), Name: "Disabled application", Kind: "public", Disabled: true, Redirects: []string{"http://localhost/callback"}}

	if _, err := database.E.Insert(client); err != nil {
		t.Fatal(err)
	}

	id := queueLinkFixture(t, *user.Email, "login")
	editLinkRequest(t, id, func(request *linkRequest) { request.Audit.ClientID = client.ID })

	if err := DrainLinkRequests(context.Background()); !errors.Is(err, apperrors.ErrApplicationUnavailable) {
		t.Fatal("queued link used an unavailable application", err)
	}

	assertLinkState(t, 1, 0, 0, 0)

	if _, err := database.E.Exec("UPDATE auth_link_requests SET attempts=7,next_attempt_at=now() WHERE id=?", id); err != nil {
		t.Fatal(err)
	}

	if err := DrainLinkRequests(context.Background()); !errors.Is(err, apperrors.ErrApplicationUnavailable) {
		t.Fatal("final failed attempt lost its cause", err)
	}

	assertLinkState(t, 0, 0, 0, 0)
}

// TestLinkRequestCommitFailureRetainsTask 在最终提交失败时，回滚链接、邮件和审计记录
func TestLinkRequestCommitFailureRetainsTask(t *testing.T) {
	user := newLinkDispatchFixture(t)
	queueLinkFixture(t, *user.Email, "reset")

	for _, query := range []string{
		`CREATE FUNCTION reject_link_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture commit rejection' USING ERRCODE='23514'; END $$`,
		`CREATE CONSTRAINT TRIGGER reject_link_commit AFTER INSERT ON audits DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION reject_link_commit()`,
	} {
		if _, err := database.E.Exec(query); err != nil {
			t.Fatal(err)
		}
	}

	if err := DrainLinkRequests(context.Background()); !errors.Is(err, apperrors.ErrLinkRequestQueue) {
		t.Fatal("deferred commit failure lost its queue classification", err)
	}

	assertLinkState(t, 1, 0, 0, 0)

	if _, err := database.E.Exec("DROP TRIGGER reject_link_commit ON audits"); err != nil {
		t.Fatal(err)
	}

	if err := DrainLinkRequests(context.Background()); err != nil {
		t.Fatal(err)
	}

	assertLinkState(t, 0, 1, 1, 1)
}
