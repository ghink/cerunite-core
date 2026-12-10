package auth

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
)

// verifyRenewalPassword 在密码哈希过程中，统计连续失败的密码次数，同时不会在哈希过程中持有数据库锁
func verifyRenewalPassword(ctx context.Context, user *model.User, password string) error {
	epoch, err := prepareVerification(ctx, user, "reauthentication")

	if err != nil {
		return err
	}

	if allowed, err := cache.Allow(ctx, "reauth", user.UID, 10, 5*time.Minute); err != nil {
		return err
	} else if !allowed {
		return apperrors.ErrVerificationExpired
	}

	valid, err := security.VerifyPasswordContext(ctx, user.PasswordHash, password)
	if err != nil {
		return err
	}
	guard, err := withVerificationGuard(ctx, user, "reauthentication", func(guard *verificationGuard) error {
		// 比较密码期间账号状态可能变化，写入验证结果前重新核对版本
		if !guard.matchesEpoch(&epoch) {
			return nil
		}

		return guard.record(valid)
	})

	if err != nil {
		return err
	}

	if guard.rejection != nil {
		return guard.rejection
	}

	if !guard.valid {
		return apperrors.ErrVerificationExpired
	}

	return nil
}
