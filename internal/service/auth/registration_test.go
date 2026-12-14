package auth

import (
	"errors"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
)

// TestConcurrentRegistrationProof 验证注册后，其审计记录仅记录一次
func TestConcurrentRegistrationProof(t *testing.T) {
	newCodeRedisFixture(t)
	engine := testutil.PostgreSQL(t)
	loadSessionTestConfig(t)
	ctx := database.WithEngine(t.Context(), engine)
	id, challenge := verifiedCodeProof(t, "register")
	proof := registrationProof{id, challenge}
	start := make(chan struct{})
	results := make(chan error, 2)
	for range 2 {
		go func() {
			<-start
			_, err := createRegisteredAccount(ctx, proof, "Account", policy.PasswordWrite{}, BrowserAuthentication{})
			results <- err
		}()
	}
	close(start)

	successes := 0
	for range 2 {
		if err := <-results; err == nil {
			successes++
		} else if !errors.Is(err, apperrors.ErrAuthenticationVerification) {
			t.Fatal(err)
		}
	}
	var accounts, audits, redemptions int
	const counts = `SELECT (SELECT count(*) FROM users WHERE email=$1),
 (SELECT count(*) FROM audits WHERE event='auth.register'), (SELECT count(*) FROM contact_code_redemptions)`
	if err := engine.DB().QueryRow(counts, challenge.Identifier).Scan(&accounts, &audits, &redemptions); err != nil {
		t.Fatal(err)
	}
	if successes != 1 || accounts != 1 || audits != 1 || redemptions != 1 {
		t.Fatal("unexpected committed registrations", successes, accounts, audits, redemptions)
	}
}

// TestRegistrationUsesCurrentContactPolicy 在策略拒绝后仍可使用的待处理注册证据
func TestRegistrationUsesCurrentContactPolicy(t *testing.T) {
	newCodeRedisFixture(t)
	engine := testutil.PostgreSQL(t)
	loadSessionTestConfig(t)
	ctx := database.WithEngine(t.Context(), engine)
	id, challenge := verifiedCodeProof(t, "register")
	proof := registrationProof{id, challenge}

	const replace = "INSERT INTO instance_settings(key,value) VALUES('identity',?::jsonb) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value"
	for _, tc := range []struct {
		settings string
		want     error
	}{
		{`{"blocked_email_domains":["example.test"]}`, apperrors.ErrEmailDomainBlocked},
		{`{"registration":false}`, apperrors.ErrRegistrationUnavailable},
		{`{"registration":true}`, nil},
	} {
		if _, err := engine.Exec(replace, tc.settings); err != nil {
			t.Fatal(err)
		}

		if _, err := createRegisteredAccount(ctx, proof, "Account", policy.PasswordWrite{}, BrowserAuthentication{}); !errors.Is(err, tc.want) {
			t.Fatal("registration did not follow the current policy", err)
		}
	}
}
