package oidc

import (
	"context"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"

	"xorm.io/xorm"
)

// ListMiniIdentities 返回与链接平台元数据相关的信息，不包括私有主体摘要
func ListMiniIdentities(ctx context.Context, engine *xorm.Engine, userID string, size, offset int) ([]identity.LinkedIdentitySummary, int64, error) {
	session := engine.NewSession().Context(ctx)
	defer session.Close()
	items, total, err := identity.ReadLinkedIdentityPage(session, userID, size, offset)
	return items, total, apperrors.WithContext(err, "account.identity.list")
}

// UnlinkMiniIdentity 解除小程序身份链接并撤销其授权
func UnlinkMiniIdentity(ctx context.Context, engine *xorm.Engine, s *model.Session, u *model.User, id, address string) error {

	err := database.Transact(ctx, engine, func(tx *xorm.Session) error {
		if err := auth.LockRecentAccountMFA(tx, s, u); err != nil {
			return auth.SessionFailure(err, apperrors.ErrAuthenticationRequired, "oidc.unlink_mini_identity")
		}
		linkedID, err := identity.UnlinkAccountIdentity(ctx, tx, u, id)
		if err != nil {
			return err
		}
		record := repository.AuditRecord(ctx, u.UID, linkedID, auditevent.IdentityMiniUnlinked, address)
		return repository.WriteAudit(ctx, database.TransactionOf(tx), record)
	})
	return apperrors.WithContext(err, "oidc.unlink_mini_identity")
}
