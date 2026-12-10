package personal

import (
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"xorm.io/xorm"
)

// lockTokenAuthority 锁定账号并验证当前的个人凭据
func lockTokenAuthority(tx *xorm.Session, hint token, hash string) (*model.User, *token, error) {
	var users []model.User
	if err := tx.Where("id=?", hint.UserID).ForUpdate().Find(&users); err != nil {
		return nil, nil, err
	}
	if len(users) != 1 || users[0].Disabled || users[0].MustChangePassword {
		return nil, nil, apperrors.ErrAuthenticationRequired
	}

	u := &users[0]
	var items []token

	// 锁定账号后再锁定个人令牌，使用数据库时间复核凭据是否仍有效
	if err := tx.Where("id=?", hint.ID).ForUpdate().Find(&items); err != nil {
		return nil, nil, err
	}
	if len(items) != 1 {
		return nil, nil, apperrors.ErrAuthenticationRequired
	}
	now, err := database.WallClock(tx)
	if err != nil {
		return nil, nil, apperrors.WithContext(err, "personal.authority.clock")
	}
	item := &items[0]
	if item.TokenHash != hash || item.UserID != u.ID || item.RevokedAt != nil ||
		!item.ExpiresAt.After(now) || item.AuthStamp != auth.CredentialStamp(u) {
		return nil, nil, apperrors.ErrAuthenticationRequired
	}
	return u, item, nil
}
