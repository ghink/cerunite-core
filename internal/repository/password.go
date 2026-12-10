package repository

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"xorm.io/xorm"
)

// ReplacePassword 更新已锁定的凭据版本，并撤销之前的账号权限
func ReplacePassword(ctx context.Context, tx *xorm.Session, user *model.User, hash string, changeRequired bool) error {
	now := time.Now().UTC()
	changes := map[string]any{
		"password_hash": hash, "must_change_password": changeRequired,
		"password_changed_at": now, "updated_at": now,
	}

	if hash != user.PasswordHash {
		ClearTemporaryAccess(changes)
	}

	// 用验证时读到的密码和双因素密钥约束更新，避免覆盖并发发生的凭据修改
	count, err := tx.Table(new(model.User)).Where("id=? AND password_hash=? AND totp_secret=?", user.ID, user.PasswordHash, user.TOTPSecret).
		Update(changes)
	if err != nil {
		return apperrors.WithContext(err, "account.password.replace.write")
	}
	if count != 1 {
		return apperrors.WithContext(apperrors.ErrAuthenticationDenied, "account.password.replace.revision")
	}
	return apperrors.WithContext(RevokeUser(ctx, tx, user), "account.password.replace.revoke")
}

// ClearTemporaryAccess 将临时密码和双因素暂停期限与正式凭据的变更一并清除
func ClearTemporaryAccess(changes map[string]any) {
	changes["temporary_password_hash"] = ""
	changes["temporary_password_expires_at"] = nil
	changes["totp_paused_until"] = nil
}
