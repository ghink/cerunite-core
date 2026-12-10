package oidc

import (
	"context"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"

	"xorm.io/xorm"
)

// RevokeApplicationConsent 原子性撤销账号的申请授权并记录审计记录
func RevokeApplicationConsent(ctx context.Context, engine *xorm.Engine, session *model.Session, user *model.User, clientID, ip string) error {
	return database.Transact(ctx, engine, func(tx *xorm.Session) error {
		// 在写入事务里重新核对账号和会话，防止使用请求开始时已过期的权限
		if err := auth.LockCurrent(tx, session, user); err != nil {
			return auth.SessionFailure(err, apperrors.ErrAuthenticationRequired, "oidc.revoke_app")
		}
		affected, err := repository.RevokeConsent(ctx, tx, user, clientID)
		if err != nil {
			return err
		}
		if !affected {
			return apperrors.ErrResourceNotFound
		}
		record := repository.AuditRecord(ctx, user.UID, clientID, auditevent.OIDCConsentRevoked, ip)
		record.ClientID = clientID

		// 将客户端标识写入撤销审计，明确用户收回的是哪个应用的授权
		return repository.WriteAudit(ctx, database.TransactionOf(tx), record)
	})
}
