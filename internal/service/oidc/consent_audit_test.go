package oidc

import (
	"context"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/repository"

	"go.gh.ink/json"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// testConsentAuditAtomicity 在无法存储审计事件时，验证授权同意并回滚相关更改
func testConsentAuditAtomicity(t *testing.T, engine *xorm.Engine, storage *Storage) {
	f := newGrantFixture(t, engine)
	f.request.Complete = false
	raw, err := json.Marshal(&f.request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = engine.Exec("DELETE FROM consents WHERE user_id=? AND client_id=?", f.user.ID, f.client.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = engine.Exec("INSERT INTO oidc_requests(id,data,expires_at) VALUES(?,?,?)", f.request.ID, string(raw), time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}

	// 在验证授权同意之前，拒绝审计写入操作，否则将回滚授权同意的更改
	if _, err = engine.Exec(
		"ALTER TABLE audits ADD CONSTRAINT audit_consent_unavailable CHECK (event NOT IN ('oidc.consent','oidc.consent_revoked')) NOT VALID"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = engine.Exec("ALTER TABLE audits DROP CONSTRAINT IF EXISTS audit_consent_unavailable") })
	ctx := repository.WithAuditContext(context.Background(), repository.AuditContext{RequestID: "audit-request", UserAgent: "audit-agent"})
	if err = storage.accept(ctx, &f.request, &f.session, &f.user, "127.0.0.1"); err == nil {
		t.Fatal("consent succeeded without audit")
	}
	pending, err := storage.Request(ctx, f.request.ID)

	if err != nil || pending.Complete {
		t.Fatal("failed consent was committed", err)
	}
	if granted, err := storage.HasConsent(ctx, f.user.ID, f.client.ID, f.request.Auth.Scopes); err != nil || granted {
		t.Fatal("failed consent grant persisted", err)
	}
	if _, err = engine.Exec("ALTER TABLE audits DROP CONSTRAINT audit_consent_unavailable"); err != nil {
		t.Fatal(err)
	}
	if err = storage.accept(ctx, pending, &f.session, &f.user, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	var count int

	if err = engine.DB().DB.QueryRow(data.StrConcat(
		"SELECT count(*) FROM audits WHERE event='oidc.consent' AND actor=$1 AND client_id=$2 ",
		"AND request_id='audit-request' AND user_agent='audit-agent' AND ip='127.0.0.1'",
	), f.user.UID, f.client.ID).Scan(&count); err != nil || count != 1 {
		t.Fatal("consent audit metadata missing", count, err)
	}
	if _, err = engine.Exec("ALTER TABLE audits ADD CONSTRAINT audit_consent_unavailable CHECK (event<>'oidc.consent_revoked') NOT VALID"); err != nil {
		t.Fatal(err)
	}
	if err := RevokeApplicationConsent(ctx, engine, &f.session, &f.user, f.client.ID, "127.0.0.1"); err == nil || apperrors.ClientFailure(err) {
		t.Fatal("revocation did not return a server failure", err)
	}
	if granted, err := storage.HasConsent(ctx, f.user.ID, f.client.ID, f.request.Auth.Scopes); err != nil || !granted {
		t.Fatal("revocation committed without audit", err)
	}
	if database.E != engine {
		t.Fatal("database fixture changed")
	}
}
