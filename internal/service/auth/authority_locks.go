package auth

import (
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"xorm.io/xorm"
)

// LockAuthority 在事务内锁定并复核当前账号和会话，供后续写入使用
func LockAuthority(tx *xorm.Session, session *model.Session, user *model.User) error {
	var live model.User
	found, err := tx.SQL("SELECT * FROM users WHERE id=? FOR SHARE", user.ID).Get(&live)

	if err != nil {
		return err
	}

	// 对照账号当前的认证状态，判断先前取得的身份凭据是否仍然有效
	if !found || live.Disabled || AuthStamp(&live) != AuthStamp(user) {
		return apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.lock_authority")
	}

	var proof model.Session
	found, err = tx.SQL("SELECT * FROM sessions WHERE id=? AND user_id=? AND expires_at>clock_timestamp() FOR SHARE", session.ID, user.ID).Get(&proof)

	if err != nil {
		return err
	}

	// 单独处理带有临时支持权限的会话，使用这份认证证明对应的限制
	if found && (proof.SupportStamp != "" || proof.Proof.HasSupport()) && session.SupportStamp == "" && !session.Proof.HasSupport() {
		return apperrors.ErrOriginalAuthenticationRequired
	}

	if !found || proof.Proof != session.Proof || !proof.AuthTime.Equal(session.AuthTime) ||
		proof.TokenHash != session.TokenHash || proof.Audience != session.Audience || proof.SupportStamp != session.SupportStamp {
		return apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.lock_authority")
	}

	return nil
}

// LockAdministratorSet 串行处理会改变可用管理员名单的操作
func LockAdministratorSet(tx *xorm.Session) error {
	_, err := tx.Exec("SELECT pg_advisory_xact_lock(?)", database.AdministratorSetLockKey)
	return apperrors.WithContext(apperrors.WithCause(apperrors.ErrServiceUnavailable, err), "administrator.membership.lock")
}
