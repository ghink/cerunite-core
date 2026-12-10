package auth

import (
	"context"
	"database/sql/driver"
	"errors"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"go.gh.ink/json"
)

// TestCredentialProofRejectsTemporaryAuthority 验证请求级别的原始身份要求
func TestCredentialProofRejectsTemporaryAuthority(t *testing.T) {
	for _, admin := range []bool{false, true} {
		audience := "account"

		if admin {
			audience = "admin"
		}

		session := &model.Session{
			Proof:        model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, Second: model.FactorTOTP},
			Audience:     audience,
			MFA:          true,
			AuthTime:     time.Now(),
			SupportStamp: "support",
		}
		user := &model.User{Admin: true}
		var err error
		if admin {
			err = (AdministratorAuthority{Session: session, User: user}).Validate()
		} else {
			ctx := WithBrowserAuthority(context.Background(), session, user)
			_, err = AccountCredentialProof(ctx)
		}

		if !errors.Is(err, apperrors.ErrOriginalAuthenticationRequired) {
			t.Fatal("temporary identity acquired permanent credential authority", err)
		}
	}
}

// TestCredentialProofRechecksLockedAuthority 验证存储的会话来源和 bearer 版本
func TestCredentialProofRechecksLockedAuthority(t *testing.T) {
	for _, tc := range []struct {
		name           string
		admin          bool
		liveSupport    string
		accountSupport string
		changedToken   bool
		elapsed        time.Duration
		want           error
	}{
		{name: "original account"},
		{name: "recent account proof expires while waiting", elapsed: 10 * time.Minute, want: apperrors.ErrAccessForbidden},
		{name: "original administrator", admin: true},
		{name: "stored account is temporary", liveSupport: "support", want: apperrors.ErrOriginalAuthenticationRequired},
		{name: "stored administrator is temporary", admin: true, liveSupport: "support", want: apperrors.ErrOriginalAuthenticationRequired},
		{name: "linked account is temporary", admin: true, accountSupport: "support", want: apperrors.ErrOriginalAuthenticationRequired},
		{name: "rotated account cookie", changedToken: true, want: apperrors.ErrAccessForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now().UTC().Truncate(time.Microsecond)
			audience := "account"

			if tc.admin {
				audience = "admin"
			}

			// 捕获事务将需要与存储的凭证进行比较的会话权限
			s := &model.Session{
				Proof:     model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, Second: model.FactorTOTP},
				ID:        "session",
				UserID:    "user",
				Audience:  audience,
				TokenHash: "current-token",
				MFA:       true,
				AuthTime:  now,
			}
			authentication, err := json.Marshal(s.Proof)

			if err != nil {
				t.Fatal(err)
			}

			query := 0
			engine := testutil.SQLEngine(t, testutil.SQLFixture{Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
				query++

				switch query {

				case 1:
					return testutil.SQLRows([]string{"id", "admin"}, []driver.Value{"user", tc.admin}), nil

				case 2:
					token := s.TokenHash
					if tc.changedToken {
						token = "rotated-token"
					}
					return testutil.SQLRows(
						[]string{"id", "user_id", "audience", "token_hash", "mfa", "auth_time", "expires_at", "support_stamp", "authentication"},
						[]driver.Value{s.ID, s.UserID, s.Audience, token, true, now, now.Add(time.Hour), tc.liveSupport, string(authentication)},
					), nil

				case 3:
					if tc.admin {
						return testutil.SQLRows(
							[]string{"id", "user_id", "audience", "expires_at", "support_stamp", "authentication"},
							[]driver.Value{"account", "user", "account", now.Add(time.Hour), tc.accountSupport, string(authentication)},
						), nil
					}
					fallthrough
				case 4:
					return testutil.SQLRows([]string{"clock"}, []driver.Value{now.Add(tc.elapsed).UnixMicro()}), nil
				default:
					t.Fatal("unexpected credential proof query")
					return nil, driver.ErrSkip
				}
			}})
			engine.SetTZDatabase(time.UTC)
			engine.SetTZLocation(time.UTC)
			old := database.E
			database.E = engine
			defer func() { database.E = old }()

			current := &model.User{ID: "user", Admin: tc.admin}
			ctx := WithBrowserAuthority(context.Background(), s, current)
			tx := engine.NewSession()
			defer tx.Close()
			var user *model.User
			if tc.admin {
				authority := AdministratorAuthority{Session: s, User: current, AccountTokenHash: security.Digest("account-token")}
				user, err = authority.Lock(tx)
			} else {
				proof, captureErr := AccountCredentialProof(ctx)
				if captureErr != nil {
					t.Fatal(captureErr)
				}
				user, err = proof.Lock(tx)
			}

			if !errors.Is(err, tc.want) || (err == nil) != (user != nil) {
				t.Fatal("credential proof did not enforce stored authority", err)
			}
		})
	}
}
