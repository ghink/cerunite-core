package auth

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
)

// record 如果验证成功，则重置；如果失败，则提交一次失败信息及其首次锁定通知
func (guard *verificationGuard) record(valid bool) error {
	guard.valid, guard.dirty = valid, true

	if valid {
		guard.state.Failures = 0
		return nil
	}

	guard.state.Failures++

	if guard.state.Failures < guard.settings.LockoutAttempts {
		return nil
	}

	// 达到失败次数上限时设置锁定截止时间，并在当前事务中记录锁定事件
	until := guard.now.Add(time.Duration(guard.settings.LockoutMinutes) * time.Minute)
	guard.state.LockedUntil = &until
	guard.state.Epoch++
	guard.rejection = guard.lockedError()
	event := auditevent.AuthMfaLocked

	if guard.purpose == "reauthentication" {
		event = auditevent.AuthReauthenticationLocked
	}

	err := repository.WriteAudit(guard.ctx, database.TransactionOf(guard.tx), repository.AuditRecord(guard.ctx, guard.user.UID, guard.user.UID, event, ""))
	return err
}

// prepareVerification 在不记录失败尝试的情况下获取当前的质询生成结果
func prepareVerification(ctx context.Context, user *model.User, purpose string) (int64, error) {
	guard, err := withVerificationGuard(ctx, user, purpose, nil)

	if err != nil {
		return 0, err
	}

	return guard.state.Epoch, guard.rejection
}

// matchesEpoch 在凭证或凭据变更之前创建的凭证被拒绝，但不将其视为猜测
func (guard *verificationGuard) matchesEpoch(expected *int64) bool {
	if expected != nil && *expected != guard.state.Epoch {
		guard.rejection = apperrors.ErrVerificationExpired
		return false
	}

	return true
}
