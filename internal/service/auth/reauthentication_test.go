package auth

import (
	"context"
	"database/sql/driver"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"github.com/lib/pq"
	"go.gh.ink/json"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// TestReauthenticationUsesCurrentFactors 验证密码更新，清除继承的多因素认证，更新验证因素以建立新的认证机制
func TestReauthenticationUsesCurrentFactors(t *testing.T) {
	oldCache, oldDB := cache.R, database.E
	t.Cleanup(func() { cache.R, database.E = oldCache, oldDB })

	if err := security.Init(base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901")), 1); err != nil {
		t.Fatal(err)
	}

	hash, err := security.HashPassword("Original-password-2026!")

	if err != nil {
		t.Fatal(err)
	}

	// 使用当前验证因素来续订练习账号和管理员账号
	for _, tc := range []struct {
		name, audience, secret, method string
		initialMFA, wantMFA            bool
		want                           error
	}{
		{"old passkey", "account", "", "password", true, false, nil},
		{"fresh factor", "account", "enrolled", "password+recovery_code", false, true, nil},
		{"administrator factor", "admin", "enrolled", "password+recovery_code", true, true, nil},
		{"administrator requires passkey", "admin", "", "", true, false, apperrors.ErrPasskeyReauthenticationRequired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cache.R = testutil.RateLimitRedis(t, 1, nil)
			clock := time.Date(2040, 1, 1, 8, 0, 0, 0, time.UTC)

			u := &model.User{ID: "user", UID: "abc123def456", Admin: true, PasswordHash: hash, TOTPSecret: tc.secret}
			s := &model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPasskey, UserVerified: tc.initialMFA},
				ID:        "session",
				UserID:    u.ID,
				TokenHash: "current-token",
				CSRF:      "current-csrf",
				Audience:  tc.audience,
				Method:    "passkey",
				MFA:       tc.initialMFA,
				AuthTime:  clock.Add(-time.Hour),
				ExpiresAt: clock.Add(time.Hour),
			}

			audits, updates := 0, 0
			database.E = reauthenticationEngine(t, u, s, clock, &updates, &audits, nil)
			input := Reauthentication{Password: "Original-password-2026!", Code: "fixture-recovery-value"}
			renewed, bearer, err := Reauthenticate(t.Context(), input, BrowserAuthentication{}, s, u)

			if tc.want != nil {
				if !errors.Is(err, tc.want) || updates != 0 || audits != 0 || Recent(s) {
					t.Fatal("rejected proof changed session authority", err)
				}

				return
			}

			if err != nil || s.MFA != tc.wantMFA || s.Method != tc.method || !Recent(s) || updates != 1 || audits != 1 {
				t.Fatal("session authority does not describe the verified factors", err, s.Method, s.MFA)
			}
			if !s.AuthTime.Equal(clock) {
				t.Fatalf("renewal authority time %s does not match the database clock %s", s.AuthTime, clock)
			}
			if renewed != s || bearer == "" || s.TokenHash != security.Digest(bearer) || s.TokenHash == "current-token" || s.CSRF == "" || s.CSRF == "current-csrf" {
				t.Fatal("successful reauthentication did not rotate both session secrets")
			}
		})
	}
}

// reauthenticationEngine 为续订和回归测试提供锁定了的账号和会话数据
func reauthenticationEngine(t *testing.T, u *model.User, s *model.Session, clock time.Time, updates, audits *int, cause error) *xorm.Engine {
	authentication, err := json.Marshal(s.Proof)

	if err != nil {
		t.Fatal(err)
	}
	// 通过单一的测试数据库提供锁定的权限和验证状态
	engine := testutil.SQLEngine(t, testutil.SQLFixture{
		Query: func(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
			switch {
			case strings.HasPrefix(query, "INSERT INTO audits"):
				if args[2].Value == auditevent.AuthReauthenticated {
					*audits++
				}
				return testutil.SQLRows([]string{"id", "created_at"}, []driver.Value{int64(1), clock}), nil
			case query == data.StrConcat("SELECT ", database.WallClockMicros):
				return testutil.SQLRows([]string{"clock"}, []driver.Value{clock.UnixMicro()}), nil

			case strings.Contains(strings.ReplaceAll(query, `"`, ""), "FROM users "):
				return testutil.SQLRows([]string{"id", "admin", "password_hash", "totp_secret"}, []driver.Value{u.ID, u.Admin, u.PasswordHash, u.TOTPSecret}), nil

			case strings.Contains(query, "instance_settings"):
				return testutil.SQLRows([]string{"value"}), nil

			case strings.Contains(query, "auth_verification_attempts"):
				credential := u.TOTPSecret
				if args[1].Value == "reauthentication" {
					credential = u.PasswordHash
				}
				return testutil.SQLRows([]string{"credential_stamp", "failures", "epoch", "locked_until"},
					[]driver.Value{security.Digest(credential), int64(0), int64(0), nil}), nil

			case strings.Contains(strings.ReplaceAll(query, `"`, ""), "FROM sessions "):
				return testutil.SQLRows(
					[]string{"id", "user_id", "token_hash", "audience", "support_stamp", "expires_at", "authentication"},
					[]driver.Value{s.ID, s.UserID, s.TokenHash, s.Audience, s.SupportStamp, s.ExpiresAt, string(authentication)},
				), nil

			case strings.Contains(query, "recovery_codes"):
				return testutil.SQLRows([]string{"count"}, []driver.Value{int64(1)}), nil

			default:
				t.Errorf("unexpected renewal query: %s", query)
				return nil, driver.ErrSkip
			}
		},

		Exec: func(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
			if strings.Contains(query, "sessions") {
				*updates++
			}

			return driver.RowsAffected(1), nil
		},
		Commit: func() error { return cause },
	})
	engine.SetTZDatabase(time.UTC)
	engine.SetTZLocation(time.UTC)
	return engine
}

// TestReauthenticationRejectsChangedAuthority 验证凭据变更、Cookie 轮换以及提交失败的情况，这些情况会导致权限无法更新
func TestReauthenticationRejectsChangedAuthority(t *testing.T) {
	oldDB := database.E
	t.Cleanup(func() { database.E = oldDB })

	// 在持久化并更新权限之前，拒绝更改凭据和会话
	for _, scenario := range []string{"credential revision", "bearer rotation", "commit failure"} {
		t.Run(scenario, func(t *testing.T) {
			u := &model.User{ID: "user", PasswordHash: "original"}
			s := &model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPasskey, UserVerified: true},
				ID:        "session",
				UserID:    u.ID,
				TokenHash: "original-token",
				CSRF:      "original-csrf",
				Audience:  "account",
				Method:    "passkey",
				MFA:       true,
				AuthTime:  time.Now().Add(-time.Hour),
				ExpiresAt: time.Now().Add(time.Hour),
			}
			storedUser, storedSession := *u, *s
			var cause error

			// 在会话更新后，更改存储的权限或拒绝提交
			if scenario == "credential revision" {
				storedUser.PasswordHash = "replacement"
			} else if scenario == "bearer rotation" {
				storedSession.TokenHash = "replacement-token"
			} else {
				cause = &pq.Error{Code: "08006", Message: "private commit diagnostics"}
			}

			updates, audits := 0, 0
			database.E = reauthenticationEngine(t, &storedUser, &storedSession, time.Now().UTC(), &updates, &audits, cause)
			proof := &reauthenticationProof{session: s, user: u, factors: model.NewAuthenticationProof(model.FactorPassword)}
			bearer, err := persistReauthentication(t.Context(), proof, "127.0.0.1")

			if err == nil || bearer != "" || Recent(s) || !s.MFA || s.Method != "passkey" || s.TokenHash != "original-token" || s.CSRF != "original-csrf" {
				t.Fatal("rejected renewal changed request authority", err)
			}

			if cause != nil {
				var typed *pq.Error

				if !errors.Is(err, cause) || !errors.As(err, &typed) || !errors.Is(err, apperrors.ErrDatabaseUnavailable) {
					t.Fatal("commit error chain lost", err)
				}
			} else if updates != 0 || audits != 0 || !errors.Is(err, apperrors.ErrVerificationExpired) {
				t.Fatal("changed authority reached persistence", err)
			}
		})
	}
}
