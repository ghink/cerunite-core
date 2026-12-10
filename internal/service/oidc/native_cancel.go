package oidc

import (
	"context"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/authrequest"
	"git.ghink.net/ghink/cerunite-core/internal/service/nativeflow"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"xorm.io/builder"
	"xorm.io/xorm"
)

// CancelNativeLogin 拒绝使用原始事务凭证进行原生登录
func CancelNativeLogin(ctx context.Context, proof nativeflow.Proof, address string) error {
	n, r, e := readNativeProof(ctx, proof, "")
	if e != nil {
		return e
	}
	sessionID, e := denyNativeRequest(ctx, n, r.Auth.ClientID, address)
	if e != nil || sessionID == "" {
		return e
	}

	// 在释放请求锁后，移除被拒绝的本地会话
	linked := builder.Select("session_id").From("native_sessions").Where(builder.Eq{"connection_id": n.ConnectionID})
	_, e = database.ForContext(ctx).Context(ctx).Where("id=? AND audience='native'", sessionID).In("id", linked).Delete(new(model.Session))
	return apperrors.WithContext(e, "oidc.native.cancel.session")
}

// denyNativeRequest 捕获最新的会话并通过其审计事件进行取消操作
func denyNativeRequest(ctx context.Context, n *nativeRequest, clientID, address string) (string, error) {
	var current Request
	err := database.Transact(ctx, database.ForContext(ctx), func(tx *xorm.Session) error {
		// 在仅持有请求锁的情况下拒绝交互
		var values []nativeRequest
		if e := tx.Where("request_id=?", n.RequestID).ForUpdate().Find(&values); e != nil {
			return e
		}
		if len(values) != 1 || values[0].Status == "consumed" {
			return nativeFailure()
		}
		now, err := database.WallClock(tx)
		if err != nil {
			return apperrors.WithContext(err, "oidc.native.cancel.clock")
		}
		if !values[0].ExpiresAt.After(now) {
			return nativeFailure()
		}

		// 一个已准备好或之前被拒绝的请求仍然可能拥有一个会话
		if values[0].Status != "pending" {
			if err := authrequest.Read(ctx, database.TransactionOf(tx), n.RequestID, &current); err != nil {
				return authrequest.LookupFailure(err, apperrors.ErrNativeLoginExpired, "oidc.native.cancel.request")
			}
		}
		if values[0].Status == "denied" {
			return nil
		}
		if _, err := tx.Table("native_requests").Where("request_id=?", n.RequestID).
			Update(map[string]any{"status": "denied"}); err != nil {
			return err
		}
		ctx = repository.WithAuditClient(ctx, clientID)

		// 取消事件绑定当前客户端和原生请求标识，便于追查这次被中断的登录
		return repository.WriteAudit(ctx, database.TransactionOf(tx),
			repository.AuditRecord(ctx, "", n.RequestID, auditevent.IdentityMiniCancelled, address),
		)
	})
	return current.SessionID, err
}
