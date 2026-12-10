package auth

import (
	"context"
	"errors"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"go.gh.ink/toolbox/data"
)

// TestPasswordRenewalFailuresAccumulateIndependently 将密码与第二因素失败的历史记录分开存储
func TestPasswordRenewalFailuresAccumulateIndependently(t *testing.T) {
	fixture := newVerificationFixture(t)
	fixture.engine.SetMaxOpenConns(1)

	for range 2 {
		if err := verifyRenewalPassword(context.Background(), fixture.user, "incorrect-password"); !errors.Is(err, apperrors.ErrVerificationExpired) {
			t.Fatal("incorrect password was not rejected", err)
		}

		cache.R = testutil.RateLimitRedis(t, 1, nil)
	}

	fixture.assertGuard(t, "reauthentication", 2, false)
	fixture.wrong(t)

	if err := verifyRenewalPassword(context.Background(), fixture.user, fixture.password); err != nil {
		t.Fatal("correct password could not clear failures", err)
	}

	fixture.assertGuard(t, "reauthentication", 0, false)
	fixture.assertGuard(t, "mfa", 1, false)

	// 仅锁定密码更新功能，同时保留独立的第二因素访问方式
	for attempt := 1; attempt <= 3; attempt++ {
		expected := apperrors.ErrVerificationExpired

		if attempt == 3 {
			expected = apperrors.ErrReauthenticationLocked
		}

		if err := verifyRenewalPassword(context.Background(), fixture.user, "incorrect-password"); !errors.Is(err, expected) {
			t.Fatal("incorrect cumulative password outcome", attempt, err)
		}
	}

	if err := verifyRenewalPassword(context.Background(), fixture.user, fixture.password); !errors.Is(err, apperrors.ErrReauthenticationLocked) {
		t.Fatal("locked password accepted a valid proof", err)
	}

	fixture.assertGuard(t, "reauthentication", 3, true)
	fixture.assertNotices(t, "auth.reauthentication_locked", 1, 2)

	if valid, err := fixture.verify(t, fixture.recovery); !valid || err != nil {
		t.Fatal("password lock prevented independent second-factor verification", err)
	}

	execVerification(t, fixture, data.StrConcat(
		"UPDATE auth_verification_attempts SET locked_until=now()-interval '1 second' WHERE user_id=? AND ",
		"purpose='reauthentication'",
	), fixture.user.ID)

	if err := verifyRenewalPassword(context.Background(), fixture.user, fixture.password); err != nil {
		t.Fatal("expired password lock did not recover", err)
	}

	fixture.assertGuard(t, "reauthentication", 0, false)
	fixture.assertNotices(t, "auth.reauthentication_locked", 1, 2)
}

// TestFactorCredentialChangeResetsLockAndRejectsStaleAuthority 替换已锁定的凭据，同时不恢复旧的质询
func TestFactorCredentialChangeResetsLockAndRejectsStaleAuthority(t *testing.T) {
	fixture := newVerificationFixture(t)
	fixture.wrong(t)
	fixture.wrong(t)

	if valid, err := fixture.verify(t, "failed"); valid || !errors.Is(err, apperrors.ErrSecondFactorLocked) {
		t.Fatal("expected a verification lock", err)
	}

	// 在保留旧请求快照的情况下更换凭据
	before := *fixture.user
	sealed, err := security.Seal("JBSWY3DPEHPK3PXP")

	if err != nil {
		t.Fatal(err)
	}

	execVerification(t, fixture, "UPDATE users SET totp_secret=? WHERE id=?", sealed, fixture.user.ID)

	if valid, err := fixture.verify(t, fixture.recovery); valid || !errors.Is(err, apperrors.ErrAuthenticationDenied) {
		t.Fatal("stale factor revision was accepted", err)
	}

	fixture.user.TOTPSecret = sealed
	epoch, err := prepareVerification(context.Background(), fixture.user, "mfa")

	if err != nil || epoch < 2 {
		t.Fatal("replacement factor did not advance the lock generation", err)
	}

	fixture.assertGuard(t, "mfa", 0, false)
	oldEpoch := int64(0)

	if valid, err := verifySecondFactor(
		context.Background(),
		fixture.user,
		fixture.recovery,
		&oldEpoch,
	); valid != "" || !errors.Is(err, apperrors.ErrVerificationExpired) {
		t.Fatal("old challenge reached the replacement factor", err)
	}

	if before.TOTPSecret == fixture.user.TOTPSecret {
		t.Fatal("credential fixture did not change its revision")
	}

	if valid, err := fixture.verify(t, fixture.recovery); !valid || err != nil {
		t.Fatal("replacement factor remained locked", err)
	}

	fixture.assertNotices(t, "auth.mfa_locked", 1, 2)
}
