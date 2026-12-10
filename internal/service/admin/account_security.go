package admin

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"

	"xorm.io/xorm"
)

// ResetAccountPassword 替换密码并撤销之前的权限
func ResetAccountPassword(ctx context.Context, engine *xorm.Engine, source OperationAuthority, uid string) (string, error) {
	password := security.Token()
	hash, err := security.HashPasswordContext(ctx, password)
	if err != nil {
		return "", err
	}

	var reset *model.User
	err = mutateAccount(ctx, engine, source.account(ctx, uid), auditevent.AdminUserPasswordReset, ordinaryMutation,
		func(tx *xorm.Session, user, actor *model.User) error {
			if err := noSelf(user, actor); err != nil {
				return err
			}
			reset = user
			return repository.ReplacePassword(ctx, tx, user, hash, true)
		})
	if err != nil {
		return "", err
	}

	// 密码修改提交后再清理与旧凭据关联的登录锁定
	auth.UnlockAfterPasswordChange(ctx, reset)
	return password, nil
}

// DeleteAccount 以确认意图删除账号，且当前没有待处理的删除审查
func DeleteAccount(ctx context.Context, engine *xorm.Engine, source OperationAuthority, uid string, confirmUID string) error {
	if confirmUID != uid {
		return apperrors.ErrUserDeletionConfirmation
	}
	return mutateAccount(ctx, engine, source.account(ctx, uid), auditevent.AdminUserDeleted, administratorMutation,
		func(tx *xorm.Session, user, actor *model.User) error {
			return deleteConfirmedAccount(ctx, tx, user, actor)
		})
}

// deleteConfirmedAccount 在删除前保留管理员会员资格并撤销账号权限
func deleteConfirmedAccount(ctx context.Context, tx *xorm.Session, user, actor *model.User) error {
	if err := noSelf(user, actor); err != nil {
		return err
	}
	if err := keepAdministrator(tx, user); err != nil {
		return err
	}

	pending, err := tx.Where("user_id = ? AND status = 'pending'", user.ID).Exist(new(model.AccountDeletionRequest))
	if err != nil {
		return err
	}
	if pending {
		return apperrors.ErrDeletionReviewRequired
	}

	// 在这次账号变更的事务中一并撤销现有会话、应用授权和个人令牌
	if err := repository.RevokeUser(ctx, tx, user); err != nil {
		return err
	}
	return repository.DeleteUser(tx, user)
}

// RevokeAccountSessions 撤销目标账号的所有身份验证权限
func RevokeAccountSessions(ctx context.Context, engine *xorm.Engine, source OperationAuthority, uid string) error {
	return mutateAccount(ctx, engine, source.account(ctx, uid), auditevent.AdminUserSessionsRevoked, ordinaryMutation,
		func(tx *xorm.Session, user, actor *model.User) error {
			if err := noSelf(user, actor); err != nil {
				return err
			}
			return repository.RevokeUser(ctx, tx, user)
		})
}

// RevokeAccountSession 撤销一个会话及其相关的应用授权
func RevokeAccountSession(ctx context.Context, engine *xorm.Engine, source OperationAuthority, uid string, id string) error {
	return mutateAccount(ctx, engine, source.account(ctx, uid), auditevent.AdminUserSessionRevoked, ordinaryMutation,
		func(tx *xorm.Session, user, actor *model.User) error {
			if err := noSelf(user, actor); err != nil {
				return err
			}
			affected, err := repository.RevokeSession(ctx, tx, user, id)
			if err != nil {
				return err
			}
			if !affected {
				return apperrors.ErrResourceNotFound
			}
			return nil
		})
}

// RevokeAccountConsent 从目标账号中移除某个应用的授权信息
func RevokeAccountConsent(ctx context.Context, engine *xorm.Engine, source OperationAuthority, uid string, clientID string) error {
	return mutateAccount(ctx, engine, source.account(ctx, uid), auditevent.AdminUserConsentRevoked, ordinaryMutation,
		func(tx *xorm.Session, user, _ *model.User) error {
			affected, err := repository.RevokeConsent(ctx, tx, user, clientID)
			if err != nil {
				return err
			}
			if !affected {
				return apperrors.ErrResourceNotFound
			}
			return nil
		})
}

// RemoveAccountFactor 移除一个支持的验证因素，并撤销该账号的先前权限
func RemoveAccountFactor(ctx context.Context, engine *xorm.Engine, source OperationAuthority, uid string, kind, id string) error {
	var event string
	switch kind {
	case "totp":
		event = auditevent.AdminUserTOTPRemoved
	case "recovery":
		event = auditevent.AdminUserRecoveryRemoved
	case "passkey":
		event = auditevent.AdminUserPasskeyRemoved
	default:
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "admin.user_factor_delete")
	}
	return mutateAccount(ctx, engine, source.account(ctx, uid), event, ordinaryMutation,
		func(tx *xorm.Session, user, actor *model.User) error {
			return removeUserFactor(ctx, tx, user, actor, kind, id)
		})
}

// UnlinkAccountIdentity 将目标账号的一个外部身份分离出来
func UnlinkAccountIdentity(ctx context.Context, engine *xorm.Engine, source OperationAuthority, uid string, id string) error {
	// 在账号变更事务中取得当前目标，后面的修改都针对锁定的账号记录
	return mutateAccount(ctx, engine, source.account(ctx, uid), auditevent.AdminUserIdentityUnlinked, ordinaryMutation,
		func(tx *xorm.Session, user, actor *model.User) error {
			if err := noSelf(user, actor); err != nil {
				return err
			}
			_, err := identity.UnlinkAccountIdentity(ctx, tx, user, id)
			return err
		})
}

// removeUserFactor 删除已验证的验证因素，并撤销账号的现有权限
func removeUserFactor(ctx context.Context, tx *xorm.Session, u, actor *model.User, kind, id string) error {
	// 目标账号与操作者相同时拒绝这项管理操作
	if err := noSelf(u, actor); err != nil {
		return err
	}

	// 在保留管理员注册的情况下，移除选定的验证因素
	switch kind {
	case "totp":
		if u.TOTPSecret == "" {
			return apperrors.ErrResourceNotFound
		}
		u.TOTPSecret = ""
		u.TOTPLastStep = 0
		if u.Admin {
			if err := requireFactor(tx, u); err != nil {
				return err
			}
		}

		changes := map[string]any{"totp_secret": "", "totp_last_step": 0}
		repository.ClearTemporaryAccess(changes)
		if _, err := tx.Table(new(model.User)).ID(u.ID).Update(changes); err != nil {
			return err
		}
		if _, err := tx.Where("user_id = ?", u.ID).Delete(new(model.RecoveryCode)); err != nil {
			return err
		}

	case "recovery":
		affected, err := tx.Where("user_id = ?", u.ID).Delete(new(model.RecoveryCode))
		if err != nil {
			return err
		}
		if affected == 0 {
			return apperrors.WithResourceID(apperrors.ErrResourceNotFound, u.UID)
		}

	case "passkey":
		affected, err := tx.Where("id = ? AND user_id = ?", id, u.ID).Delete(new(model.Credential))
		if err != nil {
			return err
		}
		if affected == 0 {
			return apperrors.ErrResourceNotFound
		}
		if u.Admin {
			if err = requireFactor(tx, u); err != nil {
				return err
			}
		}
	}

	if _, err := tx.Table(new(model.User)).Where("id = ?", u.ID).Update(map[string]any{"updated_at": time.Now().UTC()}); err != nil {
		return err
	}

	return repository.RevokeUser(ctx, tx, u)
}
