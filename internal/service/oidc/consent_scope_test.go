package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/repository"

	"xorm.io/xorm"
)

// assertStoredConsent 验证已承诺的授权同意事务中保留的确切集合
func assertStoredConsent(t *testing.T, engine *xorm.Engine, userID, clientID string, expected []string) {
	t.Helper()
	var raw string

	if err := engine.DB().DB.QueryRow("SELECT scopes::text FROM consents WHERE user_id=$1 AND client_id=$2", userID, clientID).Scan(&raw); err != nil {
		t.Fatal(err)
	}

	var scopes []string

	if err := json.Unmarshal([]byte(raw), &scopes); err != nil {
		t.Fatal(err)
	}

	slices.Sort(scopes)

	if !slices.Equal(scopes, expected) {
		t.Fatal("consent did not retain the expected scope union", scopes)
	}
}

// TestNativeConsentScopesAccumulate 通过原生账号关联保留现有浏览器的授权同意
func TestNativeConsentScopesAccumulate(t *testing.T) {
	f := newNativeFixture(t)
	user, client, connection, _, _ := f.seed(t)

	if _, err := f.engine.DB().DB.Exec("UPDATE consents SET scopes=$1::jsonb WHERE user_id=$2 AND client_id=$3",
		`["openid","offline_access","email","profile"]`, user.ID, client.ID); err != nil {
		t.Fatal(err)
	}

	start := f.begin(t, client, connection, "scope-union")
	confirmation := f.verify(t, start, client, *user.Email)
	status, result := f.confirm(t, start, client, confirmation)
	expectNativeStatus(t, status, 200, result)
	assertStoredConsent(t, f.engine, user.ID, client.ID, []string{"email", "offline_access", "openid", "profile"})
}

// mergeORMConsent 通过独立调度的 ORM 事务提交授权同意记录
func mergeORMConsent(ctx context.Context, engine *xorm.Engine, grant grantFixture) error {
	tx := engine.NewSession().Context(ctx)
	defer tx.Close()

	if err := tx.Begin(); err != nil {
		return err
	}

	if err := repository.MergeConsent(ctx, database.TransactionOf(tx), grant.user.ID, grant.client.ID, []string{"openid", "profile", "profile"}); err != nil {
		return err
	}

	return tx.Commit()
}

// TestConcurrentConsentScopesAccumulate 证明 SQL 和 ORM 编写者能够保留彼此的已提交添加内容
func TestConcurrentConsentScopesAccumulate(t *testing.T) {
	f := newIssuanceFixture(t)
	grant := newGrantFixture(t, f.engine)
	created := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	if _, err := f.engine.Exec("UPDATE consents SET created_at=? WHERE user_id=? AND client_id=?", created, grant.user.ID, grant.client.ID); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, err := f.engine.DB().DB.BeginTx(ctx, nil)

	if err != nil {
		t.Fatal(err)
	}

	defer tx.Rollback()

	if err := repository.MergeConsent(ctx, tx, grant.user.ID, grant.client.ID, []string{"openid", "email"}); err != nil {
		t.Fatal(err)
	}

	result := make(chan error, 1)
	go func() { result <- mergeORMConsent(ctx, f.engine, grant) }()
	waitBlocked(t, f.admin, f.schema, "INSERT INTO consents")

	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	if err := awaitError(t, result); err != nil {
		t.Fatal(err)
	}

	assertStoredConsent(t, f.engine, grant.user.ID, grant.client.ID, []string{"email", "offline_access", "openid", "profile"})
	var stored time.Time
	row := f.engine.DB().QueryRow("SELECT created_at FROM consents WHERE user_id=$1 AND client_id=$2", grant.user.ID, grant.client.ID)
	if err := row.Scan(&stored); err != nil || !stored.Equal(created) {
		t.Fatal("scope merge changed the original consent time", stored, err)
	}

	// 回滚添加操作必须保持已提交的联合不变
	tx, err = f.engine.DB().DB.BeginTx(ctx, nil)

	if err != nil {
		t.Fatal(err)
	}

	defer tx.Rollback()

	if err := repository.MergeConsent(ctx, tx, grant.user.ID, grant.client.ID, []string{"phone"}); err != nil {
		t.Fatal(err)
	}

	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}

	assertStoredConsent(t, f.engine, grant.user.ID, grant.client.ID, []string{"email", "offline_access", "openid", "profile"})
	verifyMergedConsentRevocation(t, f, grant)
}

// verifyMergedConsentRevocation 在获得新的明确同意之前，终止整个联合及其授权
func verifyMergedConsentRevocation(t *testing.T, f *issuanceFixture, grant grantFixture) {
	t.Helper()
	_, refresh, _, err := f.storage.CreateAccessAndRefreshTokens(f.ctx, &grant.request, "")

	if err != nil {
		t.Fatal(err)
	}

	stale := grant.session
	stale.ID = "ended-session"
	if err := RevokeApplicationConsent(f.ctx, f.engine, &stale, &grant.user, grant.client.ID, "127.0.0.1"); !errors.Is(err, apperrors.ErrAuthenticationRequired) {
		t.Fatal("consent revocation accepted an ended session", err)
	}
	stale = grant.session
	stale.TokenHash = "previous-session-revision"
	if err := RevokeApplicationConsent(f.ctx, f.engine, &stale, &grant.user, grant.client.ID, "127.0.0.1"); !errors.Is(err, apperrors.ErrAuthenticationRequired) {
		t.Fatal("consent revocation accepted a previous browser credential", err)
	}
	if err := RevokeApplicationConsent(f.ctx, f.engine, &grant.session, &grant.user, grant.client.ID, "127.0.0.1"); err != nil {
		t.Fatal("merged consent could not be revoked", err)
	}

	if found, err := f.storage.HasConsent(f.ctx, grant.user.ID, grant.client.ID, []string{"openid"}); err != nil || found {
		t.Fatal("revocation left part of the scope union active", err)
	}

	if _, err := f.storage.TokenRequestByRefreshToken(f.ctx, refresh); err == nil {
		t.Fatal("consent revocation left an earlier refresh grant usable")
	}
	err = RevokeApplicationConsent(f.ctx, f.engine, &grant.session, &grant.user, grant.client.ID, "127.0.0.1")
	if !errors.Is(err, apperrors.ErrResourceNotFound) {
		t.Fatal("already revoked consent was reported as present", err)
	}
	var revocations int
	if err := f.engine.DB().QueryRow("SELECT count(*) FROM audits WHERE actor=$1 AND client_id=$2 AND event='oidc.consent_revoked'",
		grant.user.UID, grant.client.ID).Scan(&revocations); err != nil || revocations != 1 {
		t.Fatalf("expected one consent revocation audit, got %d: %v", revocations, err)
	}

	// 新的授权同意不得恢复任何先前被撤销的作用域
	tx := f.engine.NewSession()
	defer tx.Close()

	if err := tx.Begin(); err != nil {
		t.Fatal(err)
	}

	if err := repository.MergeConsent(f.ctx, database.TransactionOf(tx), grant.user.ID, grant.client.ID, []string{"openid", "openid"}); err != nil {
		t.Fatal(err)
	}

	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	assertStoredConsent(t, f.engine, grant.user.ID, grant.client.ID, []string{"openid"})
}
