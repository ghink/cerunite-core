package oidc

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"xorm.io/xorm"
)

// ImpersonationView 公开支持工单记录的权限及其生命周期
type ImpersonationView struct {
	// ID 标识票据
	ID string `json:"id"`
	// Subject 标识被委托访问的账号
	Subject string `json:"subject"`
	// Actor 标识发出工单的管理员
	Actor string `json:"actor"`
	// ClientID 标识可能兑换票证的应用
	ClientID string `json:"client_id"`
	// Scopes 记录已批准的身份作用域
	Scopes []string `json:"scopes"`
	// Reason 记录操作员的访问说明
	Reason string `json:"reason"`
	// CreatedAt 记录票证发放的时间
	CreatedAt time.Time `json:"created_at"`
	// ExpiresAt 记录票证最后一次可兑换的时间
	ExpiresAt time.Time `json:"expires_at"`
	// ConsumedAt 记录票券兑换的详细信息
	ConsumedAt *time.Time `json:"consumed_at"`
	// RevokedAt 在撤销发生时记录撤销信息
	RevokedAt *time.Time `json:"revoked_at"`
	// SessionID 在兑换时创建的会话
	SessionID string `json:"session_id"`
	// SessionExpiresAt 从已兑换的票证中获取权限
	SessionExpiresAt *time.Time `json:"session_expires_at"`
}

// impersonationView 仅复制管理员 API 返回的票据字段
func impersonationView(row *impersonationTicket) ImpersonationView {
	return ImpersonationView{
		ID: row.ID, Subject: row.Subject, Actor: row.Actor, ClientID: row.ClientID, Scopes: row.Scopes, Reason: row.Reason,
		CreatedAt: row.CreatedAt, ExpiresAt: row.ExpiresAt, ConsumedAt: row.ConsumedAt, RevokedAt: row.RevokedAt,
		SessionID: row.SessionID, SessionExpiresAt: row.SessionExpiresAt,
	}
}

// ListImpersonationTickets 读取账号支持工单历史记录中的有限页数
func ListImpersonationTickets(ctx context.Context, engine *xorm.Engine, subject string, page model.Page) ([]ImpersonationView, int64, error) {
	rows := []impersonationTicket{}
	query := engine.Context(ctx).Where("subject=?", subject)
	total, err := query.Desc("created_at", "id").Limit(page.Size, page.Offset()).FindAndCount(&rows)
	if err != nil {
		return nil, 0, apperrors.WithContext(err, "admin.impersonation.history")
	}
	items := make([]ImpersonationView, len(rows))
	for index := range rows {
		items[index] = impersonationView(&rows[index])
	}
	return items, total, nil
}

// RevokeImpersonationTicket 撤销管理员选定的票据及相应的权限
func RevokeImpersonationTicket(
	ctx context.Context, engine *xorm.Engine, authority auth.AdministratorAuthority, subject, id, address string,
) error {
	return database.Transact(ctx, engine, func(tx *xorm.Session) error {
		// 在锁定工单之前，重新检查管理员的权限
		if err := authority.Validate(); err != nil {
			return err
		}
		actor, _, err := impersonationUsers(tx, authority.User.UID, subject)
		if err != nil {
			return err
		}
		if err := authority.Recheck(tx, actor); err != nil {
			return err
		}

		var ticket impersonationTicket
		if found, err := tx.Where("id=? AND subject=?", id, subject).ForUpdate().Get(&ticket); err != nil {
			return err
		} else if !found {
			return apperrors.ErrResourceNotFound
		}
		if ticket.RevokedAt != nil {
			return nil
		}
		if err = revokeImpersonationCredentials(ctx, tx, &ticket); err != nil {
			return err
		}
		return impersonationAudit(tx, ctx, actor.UID, ticket.Subject, auditevent.AdminImpersonationRevoked, address, &ticket)
	})
}
