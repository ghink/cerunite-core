package repository

import (
	"context"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	"xorm.io/xorm"
)

// RevokeConsent 终止依赖方会话，并撤销某个账号的授权权限
func RevokeConsent(ctx context.Context, tx *xorm.Session, user *model.User, clientID string) (bool, error) {
	if clientID == "" {
		return false, nil
	}
	var locked []model.User
	if err := tx.Table("users").Cols("id").Where("id=?", user.ID).ForUpdate().Find(&locked); err != nil {
		return false, err
	}
	if len(locked) != 1 {
		return false, apperrors.ErrUserNotFound
	}

	// 通过授权撤销和排队注销来保留账号锁定状态
	activeRPSession, err := tx.Table("oidc_rp_sessions").Where("subject=? AND client_id=? AND ended_at IS NULL", user.UID, clientID).Exist()
	if err != nil {
		return false, err
	}
	if activeRPSession {
		if err := EndRPSessions(ctx, database.TransactionOf(tx), RPSessionScope{Subject: user.UID, ClientID: clientID}); err != nil {
			return false, err
		}
	}
	count, err := tx.Table("consents").Where("user_id=? AND client_id=?", user.ID, clientID).Delete()
	if err != nil {
		return false, err
	}

	// 是否发生撤销取决于同意记录、有效会话和令牌授权，分别统计这三项
	revoked, err := RevokeTokenGrants(ctx, database.TransactionOf(tx), TokenGrantScope{Subject: &user.UID, ClientID: &clientID})
	return err == nil && (count > 0 || activeRPSession || revoked), err
}
