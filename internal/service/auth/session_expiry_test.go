package auth

import (
	"errors"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
)

// TestLockCurrentRejectsExpiryDuringTransaction 根据经过的数据库时间验证权限
func TestLockCurrentRejectsExpiryDuringTransaction(t *testing.T) {
	engine := testutil.PostgreSQL(t)
	email := "expiry@example.test"
	u := &model.User{Email: &email, ID: security.UUID(), UID: security.UID()}
	s := &model.Session{
		Proof:     model.AuthenticationProof{Version: 1, Primary: model.FactorPassword},
		ID:        security.Token(),
		UserID:    u.ID,
		TokenHash: security.Digest(security.Token()),
		Audience:  "account",
		Method:    "password",
		AuthTime:  time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	}

	if _, err := engine.Insert(u, s); err != nil {
		t.Fatal(err)
	}

	// 在事务重新验证之前，让捕获的会话过期
	tx := engine.NewSession()
	defer tx.Close()

	if err := tx.Begin(); err != nil {
		t.Fatal(err)
	}

	defer tx.Rollback()

	if err := LockCurrent(tx, s, u); err != nil {
		t.Fatal("live authority rejected", err)
	}

	if _, err := tx.Exec("UPDATE sessions SET expires_at=clock_timestamp()+interval '100 milliseconds'"); err != nil {
		t.Fatal(err)
	}

	if _, err := tx.Exec("SELECT pg_sleep(0.15)"); err != nil {
		t.Fatal(err)
	}

	if err := LockCurrent(tx, s, u); !errors.Is(err, apperrors.ErrAuthenticationDenied) {
		t.Fatal("authority expired after transaction start was accepted", err)
	}
}
