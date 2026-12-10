package repository

import (
	"context"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"xorm.io/xorm"
)

// RevokeSupportGrants 撤销支持令牌族与浏览器会话轮换无关
func RevokeSupportGrants(ctx context.Context, tx *xorm.Session, user *model.User) error {
	_, err := RevokeTokenGrants(ctx, database.TransactionOf(tx), TokenGrantScope{Subject: &user.UID, SupportOnly: true})
	return apperrors.WithContext(apperrors.WithCause(apperrors.ErrServiceUnavailable, err), "support.grants.revoke")
}
