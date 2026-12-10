package admin

import (
	"errors"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
)

// TestAdministratorAuthorityRejectsExpiryDuringTransaction 在经过一段时间之后，检查每个浏览器的权限
func TestAdministratorAuthorityRejectsExpiryDuringTransaction(t *testing.T) {
	engine := testutil.PostgreSQL(t)
	email := "expiry@example.test"
	u := &model.User{Email: &email, ID: security.UUID(), UID: security.UID(), Admin: true}

	// 以同一用户的有效账号和管理员会话为起点
	account := &model.Session{
		Proof:     model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, Second: model.FactorTOTP},
		ID:        security.Token(),
		UserID:    u.ID,
		TokenHash: security.Digest(security.Token()),
		Audience:  "account",
		Method:    "password",
		MFA:       true,
		AuthTime:  time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	}

	admin := &model.Session{
		Proof:     model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, Second: model.FactorTOTP},
		ID:        security.Token(),
		UserID:    u.ID,
		TokenHash: security.Digest(security.Token()),
		Audience:  "admin",
		Method:    "totp",
		MFA:       true,
		AuthTime:  time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	}

	if _, err := engine.Insert(u, account, admin); err != nil {
		t.Fatal(err)
	}

	authority := auth.AdministratorAuthority{Session: admin, User: u, AccountTokenHash: account.TokenHash}

	// 让每个权限依次过期，同时其事务保持开放状态
	for _, value := range []struct {
		name string
		id   string
		want error
	}{{"administrator", admin.ID, apperrors.ErrAdministratorSessionExpired}, {"account", account.ID, apperrors.ErrAccountSessionExpired}} {
		t.Run(value.name, func(t *testing.T) {
			tx := engine.NewSession()
			defer tx.Close()

			if err := tx.Begin(); err != nil {
				t.Fatal(err)
			}

			defer tx.Rollback()

			if err := authority.Recheck(tx, u); err != nil {
				t.Fatal("live authority rejected", err)
			}

			if _, err := tx.Exec("UPDATE sessions SET expires_at=clock_timestamp()+interval '100 milliseconds' WHERE id=?", value.id); err != nil {
				t.Fatal(err)
			}

			if _, err := tx.Exec("SELECT pg_sleep(0.15)"); err != nil {
				t.Fatal(err)
			}

			if err := authority.Recheck(tx, u); !errors.Is(err, value.want) {
				t.Fatal("expired browser authority accepted", err)
			}
		})
	}

	t.Run("recent authentication", func(t *testing.T) {
		tx := engine.NewSession()
		defer tx.Close()

		if err := tx.Begin(); err != nil {
			t.Fatal(err)
		}

		defer tx.Rollback()
		admin.AuthTime = time.Now().UTC().Add(-10*time.Minute + 300*time.Millisecond).Truncate(time.Microsecond)
		if _, err := tx.Exec("UPDATE sessions SET auth_time=? WHERE id=?", admin.AuthTime.Format(time.RFC3339Nano), admin.ID); err != nil {
			t.Fatal(err)
		}

		if err := authority.Recheck(tx, u); err != nil {
			t.Fatal("recent authority rejected", err)
		}

		if _, err := tx.Exec("SELECT pg_sleep(0.35)"); err != nil {
			t.Fatal(err)
		}

		if err := authority.Recheck(tx, u); !errors.Is(err, apperrors.ErrRecentAuthenticationRequired) {
			t.Fatal("authentication window elapsed during transaction was accepted", err)
		}
	})
}
