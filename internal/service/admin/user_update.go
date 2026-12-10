package admin

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"xorm.io/xorm"
)

// updateUser 应用经过验证的账号更改，并刷新持久化的响应版本
func updateUser(ctx context.Context, tx *xorm.Session, authority accountMutationAuthority, u, actor *model.User, req UserInput) error {
	// 传入更新时间时先与当前记录核对，避免覆盖其他管理员刚完成的修改
	if req.ExpectedUpdatedAt != nil && !req.ExpectedUpdatedAt.Equal(u.UpdatedAt) {
		return apperrors.ErrUserProfileChanged
	}
	before := *u
	contacts, err := applyProfile(tx, u, req)
	if err != nil {
		return err
	}
	if req.Admin != nil {
		u.Admin = *req.Admin
	}
	if req.Disabled != nil {
		u.Disabled = *req.Disabled
	}
	if !before.Admin && u.Admin && u.Disabled {
		return apperrors.ErrAdministratorAccountDisabled
	}

	sensitive, err := validateUserAuthorityChange(tx, u, actor, &before, contacts)
	if err != nil {
		return err
	}

	u.UpdatedAt = time.Now().UTC()
	clearSupport := req.Disabled != nil && (u.Disabled || before.Disabled)
	if err := persistUserUpdate(ctx, tx, &before, u, clearSupport); err != nil {
		return err
	}
	if sensitive {
		if err := auditSensitiveUserChange(ctx, tx, authority, u, actor, &before, contacts); err != nil {
			return err
		}
	}
	return reloadUser(tx, u)
}

// persistUserUpdate 保存配置更改，并在停用和重新激活时停止对访问的支持
func persistUserUpdate(ctx context.Context, tx *xorm.Session, before, user *model.User, clearSupport bool) error {
	columns := []string{
		"email", "phone", "username", "profile", "display_name", "avatar_url", "custom_data", "admin", "disabled", "updated_at",
	}
	if clearSupport {
		user.TemporaryPasswordHash = ""
		user.TemporaryPasswordExpiresAt = nil
		user.TOTPPausedUntil = nil
		columns = append(columns, "temporary_password_hash", "temporary_password_expires_at", "totp_paused_until")
	}
	return repository.UpdateUserProfile(ctx, tx, before, user, columns...)
}

// validateUserAuthorityChange 保护自助服务、最终管理员和已注册验证因素的不变量
func validateUserAuthorityChange(tx *xorm.Session, u, actor, before *model.User, contacts bool) (bool, error) {
	usernameChanged := (before.Username == nil) != (u.Username == nil) ||
		before.Username != nil && u.Username != nil && *before.Username != *u.Username
	sensitive := contacts || usernameChanged || before.Admin != u.Admin || before.Disabled != u.Disabled
	if sensitive {
		// 目标账号与操作者相同时拒绝这项管理操作
		if err := noSelf(u, actor); err != nil {
			return false, err
		}
		if before.Admin && !before.Disabled && (!u.Admin || u.Disabled) {
			if err := keepAdministrator(tx, before); err != nil {
				return false, err
			}
		}
		if u.Admin && !u.Disabled {
			if err := requireFactor(tx, u); err != nil {
				return false, err
			}
		}
	}
	return sensitive, nil
}

// auditSensitiveUserChange 撤销账号权限并记录更改的安全属性
func auditSensitiveUserChange(
	ctx context.Context, tx *xorm.Session, authority accountMutationAuthority, u, actor, before *model.User, contacts bool,
) error {
	// 在这次账号变更的事务中一并撤销现有会话、应用授权和个人令牌
	if err := repository.RevokeUser(ctx, tx, u); err != nil {
		return err
	}

	events := []string{}
	if contacts {
		events = append(events, auditevent.AdminUserContactUpdated)
	}
	if before.Admin != u.Admin {
		if u.Admin {
			events = append(events, auditevent.AdminGrant)
		} else {
			events = append(events, auditevent.AdminRevoke)
		}
	}
	if before.Disabled != u.Disabled {
		if u.Disabled {
			events = append(events, auditevent.AdminUserDisabled)
		} else {
			events = append(events, auditevent.AdminUserEnabled)
		}
	}

	for _, event := range events {
		// 同一次修改可能同时改变联系方式、管理员身份和账号状态，各项分别记录
		if err := repository.WriteAudit(ctx, database.TransactionOf(tx), authority.auditRecord(actor, u.UID, event)); err != nil {
			return err
		}
	}
	return nil
}
