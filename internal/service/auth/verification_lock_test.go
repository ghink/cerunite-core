package auth

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
)

// TestSecondFactorFailuresPersistAcrossShortWindows 将账号失败与重置请求计数器分离
func TestSecondFactorFailuresPersistAcrossShortWindows(t *testing.T) {
	fixture := newVerificationFixture(t)
	fixture.wrong(t)
	cache.R = testutil.RateLimitRedis(t, 1, nil)

	if valid, err := fixture.verify(t, "wrong-recovery"); valid || err != nil {
		t.Fatal("unexpected recovery failure", err)
	}

	cache.R = testutil.RateLimitRedis(t, 1, nil)

	if valid, err := fixture.verify(t, "failed"); valid || !errors.Is(err, apperrors.ErrSecondFactorLocked) {
		t.Fatal("cumulative failures did not lock the factor", err)
	}

	fixture.assertGuard(t, "mfa", 3, true)

	for _, proof := range []string{fixture.recovery, fixture.totpCode(t)} {
		if valid, err := fixture.verify(t, proof); valid || !errors.Is(err, apperrors.ErrSecondFactorLocked) {
			t.Fatal("locked factor accepted a proof", err)
		}
	}

	var remaining int

	if err := fixture.engine.DB().QueryRow("SELECT count(*) FROM recovery_codes WHERE user_id=$1", fixture.user.ID).Scan(
		&remaining,
	); err != nil || remaining != 1 {
		t.Fatal("locked request consumed recovery authority", remaining, err)
	}

	fixture.assertNotices(t, "auth.mfa_locked", 1, 2)
}

// TestSecondFactorSuccessClearsFailuresWithoutRedis 在保留重放拒绝的同时，为两种验证因素类型重置持久性失败
func TestSecondFactorSuccessClearsFailuresWithoutRedis(t *testing.T) {
	fixture := newVerificationFixture(t)
	fixture.wrong(t)
	fixture.wrong(t)
	cache.R = testutil.RateLimitRedis(t, 0, context.DeadlineExceeded)

	if valid, err := fixture.verify(t, fixture.recovery); !valid || err != nil {
		t.Fatal("valid factor depended on an unrelated request quota", err)
	}

	fixture.assertGuard(t, "mfa", 0, false)
	fixture.wrong(t)
	code := fixture.totpCode(t)

	if valid, err := fixture.verify(t, code); !valid || err != nil {
		t.Fatal("valid TOTP did not reset failures", err)
	}

	fixture.assertGuard(t, "mfa", 0, false)

	if valid, err := fixture.verify(t, code); valid || err != nil {
		t.Fatal("TOTP replay changed classification", err)
	}

	fixture.assertGuard(t, "mfa", 1, false)
	fixture.assertNotices(t, "auth.mfa_locked", 0, 0)
}

// TestSecondFactorLockInvalidatesOldChallenges 即使临时锁定到期后，仍拒绝预锁定凭证
func TestSecondFactorLockInvalidatesOldChallenges(t *testing.T) {
	fixture := newVerificationFixture(t)
	epoch, err := prepareVerification(context.Background(), fixture.user, "mfa")

	if err != nil {
		t.Fatal(err)
	}

	fixture.wrong(t)
	fixture.wrong(t)

	if valid, err := fixture.verify(t, "failed"); valid || !errors.Is(err, apperrors.ErrSecondFactorLocked) {
		t.Fatal("expected lock before challenge expiry", err)
	}

	execVerification(t, fixture, "UPDATE auth_verification_attempts SET locked_until=now()-interval '1 second' WHERE user_id=?", fixture.user.ID)
	valid, err := verifySecondFactor(context.Background(), fixture.user, fixture.recovery, &epoch)

	if valid != "" || !errors.Is(err, apperrors.ErrVerificationExpired) {
		t.Fatal("an old challenge regained authority after lock expiry", err)
	}

	fresh, err := prepareVerification(context.Background(), fixture.user, "mfa")

	if err != nil || fresh <= epoch {
		t.Fatal("fresh challenge did not retain its new generation", err)
	}

	if valid, err = verifySecondFactor(context.Background(), fixture.user, fixture.recovery, &fresh); valid == "" || err != nil {
		t.Fatal("new proof could not recover after lock expiry", err)
	}

	fixture.assertGuard(t, "mfa", 0, false)
	fixture.assertNotices(t, "auth.mfa_locked", 1, 2)
}

// TestSecondFactorConcurrentFailuresCreateOneLock 依次更新失败计数，每次状态变化只将一条通知加入队列
func TestSecondFactorConcurrentFailuresCreateOneLock(t *testing.T) {
	fixture := newVerificationFixture(t)
	var workers sync.WaitGroup
	failures := make(chan error, 20)

	for range 20 {
		workers.Go(func() {
			valid, err := VerifyMFA(context.Background(), fixture.user, "failed")

			if valid {
				failures <- apperrors.ErrAuthenticationDenied
				return
			}

			failures <- err
		})
	}

	workers.Wait()
	close(failures)
	locked := 0

	for err := range failures {
		if errors.Is(err, apperrors.ErrSecondFactorLocked) {
			locked++
		} else if err != nil {
			t.Fatal(err)
		}
	}

	if locked != 18 {
		t.Fatal("concurrent guesses escaped the account lock", locked)
	}

	fixture.assertGuard(t, "mfa", 3, true)
	fixture.assertNotices(t, "auth.mfa_locked", 1, 2)
}

// TestRecoveryConsumptionSerialisesWithFailureAccounting 允许在同时请求下使用一次恢复代码
func TestRecoveryConsumptionSerialisesWithFailureAccounting(t *testing.T) {
	fixture := newVerificationFixture(t)
	var workers sync.WaitGroup
	var accepted atomic.Int32
	failures := make(chan error, 8)

	for range 8 {
		workers.Go(func() {
			valid, err := VerifyMFA(context.Background(), fixture.user, fixture.recovery)

			if valid {
				accepted.Add(1)
			}

			failures <- err
		})
	}

	workers.Wait()
	close(failures)

	for err := range failures {
		if err != nil && !errors.Is(err, apperrors.ErrSecondFactorLocked) {
			t.Fatal(err)
		}
	}

	if accepted.Load() != 1 {
		t.Fatal("recovery proof was not consumed exactly once", accepted.Load())
	}

	fixture.assertGuard(t, "mfa", 3, true)
	fixture.assertNotices(t, "auth.mfa_locked", 1, 2)
}
