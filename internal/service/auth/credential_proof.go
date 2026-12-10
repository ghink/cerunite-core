package auth

import (
	"context"
	"errors"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"xorm.io/xorm"
)

// CredentialProof 将永久的凭据变更绑定到其原始的浏览器权限
type CredentialProof struct {
	session *model.Session
	user    *model.User
}

// AccountCredentialProof 验证凭据变更的原始最新账号权限
func AccountCredentialProof(ctx context.Context) (*CredentialProof, error) {
	s, u := CurrentBrowserAuthority(ctx)
	if s == nil || u == nil || !s.Proof.Valid() || s.Audience != "account" || !Recent(s) {
		return nil, apperrors.WithContext(apperrors.ErrAccessForbidden, "auth.credential_proof")
	}

	if s.SupportStamp != "" || s.Proof.HasSupport() {
		return nil, apperrors.ErrOriginalAuthenticationRequired
	}

	return &CredentialProof{session: s, user: u}, nil
}

// Lock 在凭据更新事务中重新验证原始浏览器权限
func (p *CredentialProof) Lock(tx *xorm.Session) (*model.User, error) {
	if p == nil || p.session == nil || p.user == nil {
		return nil, apperrors.WithContext(apperrors.ErrAccessForbidden, "auth.lock")
	}

	if p.user.MustChangePassword {
		return nil, apperrors.WithContext(apperrors.ErrAccessForbidden, "auth.lock")
	}
	err := LockRecentAccount(tx, p.session, p.user)
	if errors.Is(err, apperrors.ErrRecentAuthenticationRequired) || errors.Is(err, apperrors.ErrVerificationExpired) {
		err = apperrors.WithCause(apperrors.ErrAccessForbidden, err)
	}
	if err != nil {
		return nil, SessionFailure(err, apperrors.ErrAuthenticationRequired, "auth.lock")
	}
	return p.user, nil
}

// LockRecentAccount 验证获取的账号会话及其在获得写操作锁后的新鲜度
func LockRecentAccount(tx *xorm.Session, session *model.Session, user *model.User) error {
	return lockRecentAccount(tx, session, user, true)
}

// LockRecentAccountMFA 验证最近账号权限以及已注册账号所需的第二个验证因素
func LockRecentAccountMFA(tx *xorm.Session, session *model.Session, user *model.User) error {
	err := lockRecentAccount(tx, session, user, false)
	if errors.Is(err, apperrors.ErrRecentAuthenticationRequired) {
		return apperrors.ErrRecentMFARequired
	}
	if err == nil && user.TOTPSecret != "" && !session.Proof.HasMFA() {
		return apperrors.ErrRecentMFARequired
	}
	return err
}

// lockRecentAccount 锁定捕获的账号凭证，并检查其当前的有效期和身份验证时间
func lockRecentAccount(tx *xorm.Session, session *model.Session, user *model.User, originalRequired bool) error {
	if session == nil || user == nil {
		return apperrors.ErrAuthenticationRequired
	}

	// 在当前事务中锁定账号并复核凭据版本，后续写入使用同一份账号状态
	if err := LockUser(tx, user); err != nil {
		return err
	}

	var live model.Session
	found, err := tx.Where("id=?", session.ID).ForUpdate().Get(&live)
	if err != nil {
		return err
	}
	if !found || live.UserID != user.ID {
		return apperrors.ErrAuthenticationDenied
	}

	if live.Audience != "account" || live.Audience != session.Audience ||
		live.TokenHash != session.TokenHash || !live.AuthTime.Equal(session.AuthTime) || !live.Proof.Valid() || live.Proof != session.Proof {
		return apperrors.ErrVerificationExpired
	}

	// 单独处理带有临时支持权限的会话，使用这份认证证明对应的限制
	if originalRequired && (live.SupportStamp != "" || live.Proof.HasSupport()) {
		return apperrors.ErrOriginalAuthenticationRequired
	}
	if live.SupportStamp != session.SupportStamp {
		return apperrors.ErrVerificationExpired
	}

	// 在等待账号或会话行之后，测量最新性
	now, err := database.WallClock(tx)
	if err != nil {
		return apperrors.WithContext(err, "auth.credential_proof.clock")
	}
	if !live.ExpiresAt.After(now) {
		return apperrors.ErrAuthenticationDenied
	}
	if !RecentAt(&live, now) {
		return apperrors.ErrRecentAuthenticationRequired
	}
	return nil
}
