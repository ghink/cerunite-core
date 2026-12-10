package auth

import (
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	"xorm.io/xorm"
)

// AdministratorAuthority 将浏览器管理员绑定到相应的账号会话中
type AdministratorAuthority struct {
	// Session 持有高级浏览器身份验证凭证
	Session *model.Session
	// User 持有当前权限必须匹配的管理员
	User *model.User
	// AccountTokenHash 标识配套账号会话
	AccountTokenHash string
}

// Validate 验证捕获到的凭证是否能够授权管理员进行写入操作
func (a AdministratorAuthority) Validate() error {
	if a.Session == nil || a.User == nil || !a.User.Admin || a.Session.Audience != "admin" || !a.Session.Proof.HasMFA() {
		return apperrors.WithContext(apperrors.ErrAccessForbidden, "auth.administrator_authority")
	}
	if !Recent(a.Session) {
		return apperrors.ErrRecentAuthenticationRequired
	}
	if a.Session.SupportStamp != "" || a.Session.Proof.HasSupport() {
		return apperrors.ErrOriginalAuthenticationRequired
	}
	return nil
}

// Lock 在更改独立资源时，保留共享的管理员账号权限
func (a AdministratorAuthority) Lock(tx *xorm.Session) (*model.User, error) {
	if err := a.Validate(); err != nil {
		return nil, err
	}
	var current model.User
	found, err := tx.SQL("SELECT * FROM users WHERE id=? FOR SHARE", a.User.ID).Get(&current)
	if err != nil {
		return nil, SessionFailure(err, apperrors.ErrAuthenticationRequired, "auth.administrator_authority")
	}
	if !found {
		return nil, apperrors.ErrAdministratorSessionExpired
	}
	if err := a.Recheck(tx, &current); err != nil {
		return nil, err
	}
	return &current, nil
}

// Recheck 在调用者锁定账号后，验证管理员和双方的浏览器会话
func (a AdministratorAuthority) Recheck(tx *xorm.Session, current *model.User) error {
	_, _, err := a.Sessions(tx, current)
	return err
}

// Sessions 在调用者的事务中同时保留会话和它们共享的账号权限
func (a AdministratorAuthority) Sessions(tx *xorm.Session, current *model.User) (*model.Session, *model.Session, error) {
	if err := a.Validate(); err != nil {
		return nil, nil, err
	}
	if current == nil || current.ID != a.User.ID || current.Disabled || !current.Admin ||
		current.MustChangePassword || AuthStamp(current) != AuthStamp(a.User) {
		return nil, nil, apperrors.ErrAdministratorSessionExpired
	}

	// 保持高级凭证及其关联的会话活跃，直到变更成功
	var live model.Session
	const byAdmin = "SELECT * FROM sessions WHERE id=? AND user_id=? AND audience='admin' AND expires_at>clock_timestamp() FOR SHARE"
	found, err := tx.SQL(byAdmin, a.Session.ID, current.ID).Get(&live)
	if err != nil {
		return nil, nil, SessionFailure(err, apperrors.ErrAdministratorSessionExpired, "auth.administrator_session")
	}
	if found && (live.SupportStamp != "" || live.Proof.HasSupport()) {
		return nil, nil, apperrors.ErrOriginalAuthenticationRequired
	}
	if !found || live.Proof != a.Session.Proof || !live.AuthTime.Equal(a.Session.AuthTime) ||
		live.TokenHash != a.Session.TokenHash || live.SupportStamp != a.Session.SupportStamp {
		return nil, nil, apperrors.ErrAdministratorSessionExpired
	}
	account, err := a.lockCompanion(tx, current.ID)
	if err != nil {
		return nil, nil, err
	}
	return account, &live, validateAdministratorSessions(tx, account, &live, true)
}

// lockCompanion 保留与管理员关联的原始账号会话
func (a AdministratorAuthority) lockCompanion(tx *xorm.Session, userID string) (*model.Session, error) {
	var account model.Session
	const byAccount = "SELECT * FROM sessions WHERE token_hash=? AND user_id=? AND audience='account' AND expires_at>clock_timestamp() FOR SHARE"
	found, err := tx.SQL(byAccount, a.AccountTokenHash, userID).Get(&account)
	if err != nil {
		return nil, SessionFailure(err, apperrors.ErrAccountSessionExpired, "auth.administrator_account")
	}
	if !found {
		return nil, apperrors.ErrAccountSessionExpired
	}
	return &account, nil
}

// LockAdministratorSessionPair 同时保留之前操作所引用的两个会话
func LockAdministratorSessionPair(
	tx *xorm.Session, userID, accountID, administratorID string, requireRecent bool,
) (*model.Session, *model.Session, error) {
	var sessions []model.Session
	const query = "SELECT * FROM sessions WHERE user_id=? AND id IN (?,?) AND expires_at>clock_timestamp() ORDER BY id FOR SHARE"
	if err := tx.SQL(query, userID, accountID, administratorID).Find(&sessions); err != nil {
		return nil, nil, SessionFailure(err, apperrors.ErrAdministratorSessionExpired, "auth.administrator_session_pair")
	}
	var account, admin *model.Session
	for i := range sessions {
		switch sessions[i].ID {
		case accountID:
			account = &sessions[i]
		case administratorID:
			admin = &sessions[i]
		}
	}
	return account, admin, validateAdministratorSessions(tx, account, admin, requireRecent)
}

// validateAdministratorSessions 验证角色、原始凭据以及任何所需的身份验证年龄
func validateAdministratorSessions(tx *xorm.Session, account, admin *model.Session, requireRecent bool) error {
	if admin == nil || admin.Audience != "admin" || !admin.Proof.HasMFA() {
		return apperrors.ErrAdministratorSessionExpired
	}
	if account == nil || account.Audience != "account" || !account.Proof.Valid() {
		return apperrors.ErrAccountSessionExpired
	}

	// 在获取两个会话锁之后，检查数据库时钟
	now, err := database.WallClock(tx)
	if err != nil {
		return apperrors.WithContext(err, "auth.administrator.clock")
	}
	if !admin.ExpiresAt.After(now) {
		return apperrors.ErrAdministratorSessionExpired
	}
	if !account.ExpiresAt.After(now) {
		return apperrors.ErrAccountSessionExpired
	}

	// 单独处理带有临时支持权限的会话，使用这份认证证明对应的限制
	if account.SupportStamp != "" || account.Proof.HasSupport() || admin.SupportStamp != "" || admin.Proof.HasSupport() {
		return apperrors.ErrOriginalAuthenticationRequired
	}
	if requireRecent && !RecentAt(admin, now) {
		return apperrors.ErrRecentAuthenticationRequired
	}
	return nil
}
