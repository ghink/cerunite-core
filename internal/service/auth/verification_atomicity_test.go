package auth

import (
	"errors"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"github.com/lib/pq"
)

// TestVerificationCommitFailureRollsBackProofAndNotices 在所有事务性影响之后，检查延迟的数据库故障
func TestVerificationCommitFailureRollsBackProofAndNotices(t *testing.T) {
	// 在验证因素后拒绝延迟提交或锁定通知
	for _, scenario := range []string{"lock", "recovery", "TOTP"} {
		t.Run(scenario, func(t *testing.T) {
			fixture := newVerificationFixture(t)
			fixture.wrong(t)
			fixture.wrong(t)
			code := "failed"

			if scenario == "recovery" {
				code = fixture.recovery
			} else if scenario == "TOTP" {
				code = fixture.totpCode(t)
			}

			execVerification(t, fixture, `CREATE FUNCTION reject_verification_commit() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'private verification commit diagnostics' USING ERRCODE='P0001'; END $$`)
			execVerification(t, fixture, `CREATE CONSTRAINT TRIGGER reject_verification_commit
AFTER UPDATE ON auth_verification_attempts DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW EXECUTE FUNCTION reject_verification_commit()`)
			// 确认每次操作在执行重试之前都会回滚，以确保数据的完整性
			valid, err := fixture.verify(t, code)
			var original *pq.Error

			if valid || !errors.Is(err, apperrors.ErrDatabaseFailure) || !errors.As(err, &original) || original.Code != "P0001" {
				t.Fatal("deferred commit failure was not preserved", err)
			}

			fixture.assertGuard(t, "mfa", 2, false)
			fixture.assertNotices(t, "auth.mfa_locked", 0, 0)
			assertUnconsumedFactors(t, fixture)
			execVerification(t, fixture, "DROP TRIGGER reject_verification_commit ON auth_verification_attempts")
			valid, err = fixture.verify(t, code)

			if scenario == "lock" {
				if valid || !errors.Is(err, apperrors.ErrSecondFactorLocked) {
					t.Fatal("retry did not commit the lock", err)
				}

				fixture.assertGuard(t, "mfa", 3, true)
				fixture.assertNotices(t, "auth.mfa_locked", 1, 2)
			} else if !valid || err != nil {
				t.Fatal("rolled-back proof could not be retried", err)
			}
		})
	}
}

// assertUnconsumedFactors 验证被拒绝的事务时保留了两种一次性凭证
func assertUnconsumedFactors(t *testing.T, fixture *verificationFixture) {
	t.Helper()
	var codes int
	var lastStep int64

	if err := fixture.engine.DB().QueryRow("SELECT count(*) FROM recovery_codes WHERE user_id=$1", fixture.user.ID).Scan(&codes); err != nil {
		t.Fatal(err)
	}

	if err := fixture.engine.DB().QueryRow("SELECT totp_last_step FROM users WHERE id=$1", fixture.user.ID).Scan(&lastStep); err != nil {
		t.Fatal(err)
	}

	if codes != 1 || lastStep != 0 {
		t.Fatal("failed transaction consumed a factor", codes, lastStep)
	}
}

// TestInvalidStoredFactorDoesNotConsumeFailureBudget 将无法读取的注册凭据视为操作失败
func TestInvalidStoredFactorDoesNotConsumeFailureBudget(t *testing.T) {
	fixture := newVerificationFixture(t)
	execVerification(t, fixture, "UPDATE users SET totp_secret='unreadable' WHERE id=?", fixture.user.ID)
	fixture.user.TOTPSecret = "unreadable"
	valid, err := fixture.verify(t, "123456")

	if valid || !errors.Is(err, apperrors.ErrServiceUnavailable) {
		t.Fatal("stored credential failure became a rejected user proof", err)
	}

	var records int

	if err := fixture.engine.DB().QueryRow("SELECT count(*) FROM auth_verification_attempts WHERE user_id=$1", fixture.user.ID).Scan(
		&records,
	); err != nil || records != 0 {
		t.Fatal("operational failure committed a verification counter", records, err)
	}

	fixture.assertNotices(t, "auth.mfa_locked", 0, 0)
}
