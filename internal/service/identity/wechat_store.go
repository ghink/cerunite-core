package identity

import (
	"context"
	"database/sql"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"

	"go.gh.ink/json"
	"go.gh.ink/toolbox/data"
	"xorm.io/builder"
)

type componentSecrets struct {
	Purpose string    `json:"purpose"`
	AppID   string    `json:"app_id"`
	Ticket  string    `json:"ticket"`
	Token   string    `json:"token"`
	Expires time.Time `json:"expires"`
}

// openComponentSecrets 加载并解密微信组件凭据
func openComponentSecrets(appID, sealed string) (*componentSecrets, error) {
	if sealed == "" {
		return &componentSecrets{Purpose: "wechat-component/v1", AppID: appID}, nil
	}

	raw, err := security.Open(sealed)
	var value componentSecrets

	if err != nil || json.Unmarshal([]byte(raw), &value) != nil || value.Purpose != "wechat-component/v1" || value.AppID != appID {
		return nil, apperrors.ErrPlatformUnavailable
	}

	return &value, nil
}

// sealPlatformSecrets 加密更新的平台凭据
func sealPlatformSecrets(value any) (string, error) {
	raw, err := json.Marshal(value)

	if err != nil {
		return "", apperrors.WithCause(apperrors.ErrPlatformUnavailable, err)
	}

	// 在写入存储前封装敏感值，后续使用时再打开
	sealed, err := security.Seal(string(raw))

	if err != nil {
		return "", apperrors.WithCause(apperrors.ErrPlatformUnavailable, err)
	}

	return sealed, nil
}

type lockedComponent struct {
	sealed       string
	lastTicket   time.Time
	refreshOwner string
}

// lockWechatComponent 锁定组件，再读取当前凭据、票据时间和刷新租约持有人
func lockWechatComponent(ctx context.Context, tx database.Transaction, appID string) (lockedComponent, error) {
	if _, err := tx.ExecContext(ctx, "INSERT INTO platform_components(platform,component_app_id) VALUES('wechat',$1) ON CONFLICT DO NOTHING", appID); err != nil {
		return lockedComponent{}, err
	}

	var row lockedComponent
	err := tx.QueryRowContext(ctx, `SELECT sealed_credentials,last_ticket_at,refresh_owner FROM platform_components
		WHERE platform='wechat' AND component_app_id=$1
		FOR UPDATE`, appID).Scan(&row.sealed, &row.lastTicket, &row.refreshOwner)
	return row, err
}

// StoreVerifiedEvent 验证并保留已授权的微信回调，同时撤销授权
func (c *WechatComponent) StoreVerifiedEvent(ctx context.Context, db *sql.DB, event *WechatEvent, ip string) error {
	if event == nil || event.componentAppID != c.appID {
		return apperrors.ErrPlatformSignature
	}

	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	// 回调中的数据库步骤共用同一事务，返回错误时整笔操作回滚
	return database.TransactSQL(ctx, db, nil, func(tx database.Transaction) error {
		return c.recordVerifiedEvent(ctx, tx, event, ip)
	})
}

// recordVerifiedEvent 记录回调接收信息，并在同一事务中应用其效果
func (c *WechatComponent) recordVerifiedEvent(ctx context.Context, tx database.Transaction, event *WechatEvent, ip string) error {
	row, err := lockWechatComponent(ctx, tx, c.appID)
	if err != nil {
		return err
	}

	// 在同一组件事务中插入回执并应用事件
	result, err := tx.ExecContext(ctx, `INSERT INTO platform_event_receipts(platform,component_app_id,id,expires_at) VALUES('wechat',$1,$2,now()+interval
		'25 hours') ON CONFLICT DO NOTHING`, c.appID, event.ID)

	if err != nil {
		return err
	}

	// 已登记过的微信事件直接结束，只有首次写入回执时才应用事件
	count, err := result.RowsAffected()
	if err != nil || count == 0 {
		return err
	}
	return c.applyVerifiedEvent(ctx, tx, event, row.sealed, row.lastTicket, ip)
}

// revokePlatformGrant 撤销一个委托的平台授权及其相关的会话
func revokePlatformGrant(ctx context.Context, tx database.Transaction, platform, componentID, appID string, at time.Time, ip string) error {
	if _, err := tx.ExecContext(ctx, `INSERT INTO platform_revocations(platform,component_app_id,app_id,revoked_at) VALUES($1,$2,$3,$4)
		ON CONFLICT(platform,component_app_id,app_id) DO
		UPDATE SET revoked_at=GREATEST(platform_revocations.revoked_at,EXCLUDED.revoked_at)`, platform, componentID, appID, at); err != nil {
		return err
	}

	rows, err := tx.QueryContext(ctx, `UPDATE platform_connections SET status='revoked',sealed_credentials='',authority_epoch=authority_epoch+1,
		last_checked_at=now(),last_check_result='invalid',updated_at=now()
		WHERE platform=$1 AND component_app_id=$2
		AND app_id=$3 AND status IN ('authorized','active')
		AND date_trunc('second',COALESCE(grant_started_at,authorised_at)) <= $4
		RETURNING id,client_id`, platform, componentID, appID, at)

	if err != nil {
		return err
	}

	// 在发出该事务的会话和审计语句之前，关闭返回的行
	type revoked struct{ id, clientID string }
	items := []revoked{}

	for rows.Next() {
		var item revoked

		if err := rows.Scan(&item.id, &item.clientID); err != nil {
			rows.Close()
			return err
		}

		items = append(items, item)
	}

	err = rows.Err()
	rows.Close()

	if err != nil {
		return err
	}

	for _, item := range items {
		if err := revokeConnectionAuthority(ctx, tx, platform, ip, item.id, item.clientID); err != nil {
			return err
		}
	}

	return nil
}

// applyVerifiedEvent 在其接收事务中应用有序的票据或撤销事件
func (c *WechatComponent) applyVerifiedEvent(
	ctx context.Context, tx database.Transaction, event *WechatEvent, sealed string, lastTicket time.Time, ip string,
) error {
	switch event.Kind {
	case "component_verify_ticket":
		if event.CreatedAt.After(lastTicket) {
			value, err := openComponentSecrets(c.appID, sealed)

			if err != nil {
				return err
			}

			value.Ticket = event.VerifyTicket
			sealed, err = sealPlatformSecrets(value)

			if err != nil {
				return err
			}

			if _, err := database.ExecBuilder(ctx, tx, builder.Postgres().
				Update(builder.Eq{
					"sealed_credentials": sealed,
					"last_ticket_at":     event.CreatedAt,
					"refresh_failed_at":  "epoch",
					"updated_at":         builder.Expr("now()"),
				}).From("platform_components").
				Where(builder.Eq{"platform": "wechat", "component_app_id": c.appID})); err != nil {
				return err
			}
		}
	case "unauthorized":
		if err := revokePlatformGrant(ctx, tx, "wechat", c.appID, event.AppID, event.CreatedAt, ip); err != nil {
			return err
		}
	case "authorized", "updateauthorized":
		// 在管理员授权流程完成之前，保留现有的客户端绑定
	default:
		// 另一种事件仅留下其接收记录
	}

	return nil
}

// revokeConnectionAuthority 终止连接中的会话并记录撤销操作的相关审计记录
func revokeConnectionAuthority(ctx context.Context, tx database.Transaction, platform, ip, id, clientID string) error {
	if err := repository.EndRPSessions(ctx, tx, repository.RPSessionScope{ConnectionID: id}); err != nil {
		return err
	}

	audit := repository.AuditRecord(ctx, data.StrConcat("platform:", platform), id, auditevent.IdentityPlatformRevoked, ip)
	audit.ClientID = clientID

	if err := repository.WriteAudit(ctx, tx, audit); err != nil {
		return err
	}

	if _, err := database.ExecBuilder(ctx, tx, builder.Postgres().Delete(builder.Eq{"connection_id": id}).
		From("platform_authorisations")); err != nil {
		return err
	}

	return nil
}
