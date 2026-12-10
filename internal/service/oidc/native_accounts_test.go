package oidc

import (
	"errors"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
)

// TestMiniUnlinkRechecksDatabaseTime 验证在锁定会话后，变更操作是否使用了正确的时钟
func TestMiniUnlinkRechecksDatabaseTime(t *testing.T) {
	engine := testutil.PostgreSQL(t)
	grant := newGrantFixture(t, engine)
	grant.session.AuthTime = time.Now().UTC().Truncate(time.Microsecond).Add(-11 * time.Minute)
	if _, err := engine.Exec("UPDATE sessions SET auth_time=? WHERE id=?", grant.session.AuthTime, grant.session.ID); err != nil {
		t.Fatal(err)
	}
	var session model.Session
	if found, err := engine.ID(grant.session.ID).Get(&session); err != nil || !found {
		t.Fatal("expected the stored session", err)
	}
	session.ObserveDatabaseTime(session.AuthTime.Add(time.Minute))
	if !auth.Recent(&session) {
		t.Fatal("expected recent authority at request entry")
	}
	err := UnlinkMiniIdentity(t.Context(), engine, &session, &grant.user, grant.user.ID, "")
	if !errors.Is(err, apperrors.ErrRecentMFARequired) {
		t.Fatal("unlink did not require renewed authentication", err)
	}
}
