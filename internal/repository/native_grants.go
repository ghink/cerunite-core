package repository

import (
	"context"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"xorm.io/xorm"
)

// RevokeNativeIdentityGrants 撤销为某个关联平台身份颁发的令牌
func RevokeNativeIdentityGrants(ctx context.Context, tx *xorm.Session, subject, identityID string) error {
	_, err := RevokeTokenGrants(ctx, database.TransactionOf(tx), TokenGrantScope{Subject: &subject, NativeIdentityID: &identityID, IncludeRevoked: true})
	return err
}
