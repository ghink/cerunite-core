package account

import (
	"context"
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	authsvc "git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"
	"xorm.io/xorm"
)

// ListPasskeys 为当前账号加载已注册的通行密钥
func ListPasskeys(ctx context.Context, engine *xorm.Engine, userID string) ([]repository.PasskeySummary, error) {
	rows, err := repository.ReadPasskeySummaries(engine.Context(ctx).Desc("created_at"), userID)
	return rows, apperrors.WithContext(err, "account.passkey.list")
}

// StartPasskeyRegistration 为已验证的账号准备驻留通行密钥选项
func StartPasskeyRegistration(ctx context.Context, req authsvc.BrowserAuthentication, a Authority) (any, string, error) {
	if err := a.RequireRecent(); err != nil {
		return nil, "", err
	}
	options, id, err := authsvc.BeginAccountPasskey(ctx, req, a.Session, a.User)
	return options, id, authsvc.SessionFailure(err, apperrors.ErrVerificationExpired, "account.passkey_begin")
}

// FinishPasskeyRegistration 验证显示标签，并存储已注册的通行密钥
func FinishPasskeyRegistration(ctx context.Context, req authsvc.BrowserAuthentication, a Authority, input authsvc.PasskeyRegistrationInput) error {
	if err := a.RequireRecent(); err != nil {
		return err
	}
	input.Name = strings.TrimSpace(input.Name)
	if input.Name == "" {
		input.Name = "Passkey"
	}
	if len([]rune(input.Name)) > 80 {
		return apperrors.ErrCredentialNameTooLong
	}
	err := authsvc.CompleteAccountPasskey(ctx, req, a.Session, a.User, input)
	return authsvc.SessionFailure(err, apperrors.ErrVerificationExpired, "account.passkey_finish")
}

// DeletePasskey 在保留管理员权限的情况下移除已注册的通行密钥
func DeletePasskey(ctx context.Context, engine *xorm.Engine, a Authority, id string) error {
	// 敏感操作要求近期认证，先核对当前会话的验证时间
	if err := a.RequireRecent(); err != nil {
		return err
	}
	return withAccountTx(ctx, engine, a, authsvc.LockRecentAccount, "account.passkey.delete", func(tx *xorm.Session) error {
		if err := removePasskey(tx, a.User, id); err != nil {
			return err
		}
		record := repository.AuditRecord(ctx, a.User.UID, a.User.UID, auditevent.AccountPasskeyDelete, a.Address)
		return repository.WriteAudit(ctx, database.TransactionOf(tx), record)
	})
}

// removePasskey 在保留有效的登录方法的同时删除拥有的通行密钥
func removePasskey(tx *xorm.Session, u *model.User, id string) error {
	exists, err := tx.Where("id = ? AND user_id = ?", id, u.ID).Exist(new(model.Credential))
	if err != nil {
		return err
	}
	if !exists {
		return apperrors.ErrResourceNotFound
	}

	// 在删除选定的凭据之前，保留另一个管理员验证因素
	if u.Admin && u.TOTPSecret == "" {
		count, e := tx.Where("user_id = ?", u.ID).Count(new(model.Credential))

		if e != nil {
			return e
		}

		if count <= 1 {
			return apperrors.ErrLastAdministratorFactor
		}
	}

	// 在账号上保持一种可用的登录方式
	if err = identity.RequirePasskeyRemovable(tx, u, id); err != nil {
		return err
	}

	removed, err := tx.Where("id = ? AND user_id = ?", id, u.ID).Delete(new(model.Credential))
	if err != nil {
		return err
	}
	if removed == 0 {
		return apperrors.ErrResourceNotFound
	}

	return nil
}
