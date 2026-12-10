package auth

import (
	"context"

	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"xorm.io/xorm"
)

// ResetPassword 验证凭证并替换账号的当前密码
func ResetPassword(ctx context.Context, challengeID, code, password, mfa string, request BrowserAuthentication) error {
	challenge, err := VerifyCode(ctx, challengeID, code, "reset", request.Browser, string(browserRequestFor(ctx).audience), false)
	if err != nil {
		return SessionFailure(err, apperrors.ErrAuthenticationVerification, "auth.reset")
	}
	user, err := verifiedContactAccount(ctx, challenge)
	if err != nil {
		return err
	}

	// 在事务中获取恢复权限之前，先检查替换值
	checkAccount := func() error {
		return RejectCurrentPassword(ctx, user, password)
	}

	// 按当前实例的密码策略验证候选密码，再把通过校验的结果交给写入步骤
	return policy.WithPassword(ctx, password, user, checkAccount, func(accepted policy.PasswordWrite) error {
		return commitPasswordReset(ctx, user, challenge, challengeID, mfa, accepted, request.Address)
	})
}

// RejectCurrentPassword 当账号已经拥有密码时，需要不同的值
func RejectCurrentPassword(ctx context.Context, user *model.User, password string) error {
	if user.PasswordHash == "" {
		return nil
	}
	same, err := security.VerifyPasswordContext(ctx, user.PasswordHash, password)
	if err != nil {
		return apperrors.WithContext(err, "account.password.compare")
	}
	if same {
		return apperrors.ErrPasswordUnchanged
	}
	return nil
}

// commitPasswordReset 在密码更换过程中重新验证联系人的质询信息
func commitPasswordReset(
	ctx context.Context, user *model.User, challenge *CodeChallenge, challengeID, mfa string, accepted policy.PasswordWrite, address string,
) error {
	err := withPasswordRecovery(ctx, user, mfa, func(tx *xorm.Session) error {
		if err := acceptCodeAttempt(ctx, challengeID, challenge, true, false); err != nil {
			return err
		}
		return replaceRecoveredPassword(ctx, tx, user, accepted, address)
	})
	if err != nil {
		return SessionFailure(err, apperrors.ErrAuthenticationVerification, "auth.password.reset")
	}

	// 在清除缓存之前，已提交的密码会使质询的权限修订无效
	ClearCommittedCode(ctx, challengeID, challenge, "auth.password.reset.cleanup")
	UnlockAfterPasswordChange(ctx, user)
	return nil
}

// withPasswordRecovery 锁定账号权限并选择性的执行二次验证
func withPasswordRecovery(ctx context.Context, user *model.User, code string, change func(*xorm.Session) error) error {
	if user.TOTPSecret == "" {
		return database.Transact(ctx, database.ForContext(ctx), func(tx *xorm.Session) error {
			// 在当前事务中锁定账号并复核凭据版本，后续写入使用同一份账号状态
			if err := LockUser(tx, user); err != nil {
				return err
			}
			return change(tx)
		})
	}
	factor, err := VerifySecondFactorWithAction(ctx, user, code, nil, func(tx *xorm.Session, _ model.AuthenticationFactor) error {
		return change(tx)
	})
	if err != nil {
		return err
	}
	if factor == "" {
		return denied()
	}
	return nil
}

// replaceRecoveredPassword 更新凭据，撤销登录权限，并记录重置审计记录
func replaceRecoveredPassword(ctx context.Context, tx *xorm.Session, user *model.User, accepted policy.PasswordWrite, address string) error {
	if err := accepted.Hold(tx); err != nil {
		return err
	}
	if err := repository.ReplacePassword(ctx, tx, user, accepted.Hash, false); err != nil {
		return SessionFailure(err, apperrors.ErrAuthenticationDenied, "auth.password.reset.replace")
	}
	record := repository.AuditRecord(ctx, user.UID, user.UID, auditevent.AuthPasswordReset, address)
	err := repository.WriteAudit(ctx, database.TransactionOf(tx), record)
	return SessionFailure(err, apperrors.ErrAuthenticationDenied, "auth.password.reset.audit")
}
