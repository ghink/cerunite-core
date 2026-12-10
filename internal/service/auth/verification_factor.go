package auth

import (
	"context"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// verifySecondFactor 消耗当前的凭证，并将其结果记录在账号锁定下
func verifySecondFactor(ctx context.Context, user *model.User, code string, expected *int64) (model.AuthenticationFactor, error) {
	return VerifySecondFactorWithAction(ctx, user, code, expected, nil)
}

// VerifySecondFactorWithAction 在事务中应用一个可选的变更，该变更需要其凭证作为验证
func VerifySecondFactorWithAction(
	ctx context.Context, user *model.User, code string, expected *int64, complete func(*xorm.Session, model.AuthenticationFactor) error,
) (model.AuthenticationFactor, error) {
	if user == nil || user.TOTPSecret == "" {
		return "", nil
	}

	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	var factor model.AuthenticationFactor
	guard, err := withVerificationGuard(ctx, user, "mfa", func(guard *verificationGuard) error {
		if !guard.matchesEpoch(expected) {
			return nil
		}

		var err error
		factor, err = consumeSecondFactor(guard, code)

		if err != nil {
			return err
		}

		if err := guard.record(factor != ""); err != nil {
			return err
		}

		// 在同一事务内记录验证结果并执行成功回调，避免验证凭据已消耗而操作未完成
		if guard.valid && complete != nil {
			return complete(guard.tx, factor)
		}
		return nil
	})

	if err != nil {
		return "", err
	}

	if !guard.valid {
		return "", guard.rejection
	}

	return factor, guard.rejection
}

// consumeSecondFactor 原子性地使用一个恢复哈希值或之前未使用的 TOTP 间隔
func consumeSecondFactor(guard *verificationGuard, code string) (model.AuthenticationFactor, error) {
	user := guard.user

	if len(code) != 6 {
		// 恢复码按账号计算摘要，只有成功删除一条记录才能算作本次验证成功
		hash, err := security.MAC(data.StrConcat("recovery:", user.ID, ":", strings.ToLower(code)))
		if err != nil {
			return "", err
		}
		count, err := guard.tx.Where("user_id=? AND hash=?", user.ID, hash).Delete(new(model.RecoveryCode))

		if count == 1 && err == nil {
			return model.FactorRecoveryCode, recordRecoveryCodeUse(guard)
		}

		return "", err
	}

	secret, err := security.Open(user.TOTPSecret)

	if err != nil {
		return "", apperrors.WithContext(apperrors.WithCause(apperrors.ErrServiceUnavailable, err), "mfa.secret.read")
	}

	step, valid := TOTPStep(secret, code, time.Now().UTC())

	if !valid {
		return "", nil
	}

	count, err := guard.tx.Table(new(model.User)).Where("id=? AND totp_secret=? AND totp_last_step<?", user.ID, user.TOTPSecret, step).
		Update(map[string]any{"totp_last_step": step})

	if count == 1 && err == nil {
		return model.FactorTOTP, nil
	}

	return "", err
}

// recordRecoveryCodeUse 审计与删除同一事务中的已验证消费行为
func recordRecoveryCodeUse(guard *verificationGuard) error {
	userID, uid := guard.user.ID, guard.user.UID
	remaining, err := guard.tx.Where("user_id=?", userID).Count(new(model.RecoveryCode))
	if err != nil {
		return err
	}
	record := repository.AuditRecord(guard.ctx, uid, uid, auditevent.AuthRecoveryCodeUsed, "")
	record.Details = map[string]any{"codes_remaining": remaining}
	return repository.WriteAudit(guard.ctx, database.TransactionOf(guard.tx), record)
}
