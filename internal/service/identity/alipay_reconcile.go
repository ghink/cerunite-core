package identity

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"xorm.io/builder"
)

// ReconcileDelegatedAuthorisations 验证一批有限的委托支付宝授权
func (p *AlipayPlatform) ReconcileDelegatedAuthorisations(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	owner, err := acquireReconciliationLease(ctx)

	if err != nil || owner == "" {
		return err
	}

	err = p.reconcileAuthorisations(ctx, owner)

	if releaseErr := releaseReconciliationLease(ctx, owner); releaseErr != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrPlatformUnavailable, errors.Join(err, releaseErr)), "identity.alipay.reconcile.release")
	}

	return err
}

// reconcileAuthorisations 在持有有界任务租约时，验证委托的授权
func (p *AlipayPlatform) reconcileAuthorisations(ctx context.Context, owner string) error {
	items := []Connection{}

	const due = `platform='alipay' AND access_mode='delegated'
		AND component_app_id=? AND status IN ('authorized','active')
		AND (last_checked_at IS NULL OR last_checked_at<now()-interval '30 seconds')`
	query := database.ForContext(ctx).Context(ctx).Where(due, p.appID).
		Cols("id", "platform", "component_app_id", "client_id", "app_id", "authority_epoch", "sealed_credentials")
	if err := query.OrderBy("last_checked_at ASC NULLS FIRST,id").Limit(10).Find(&items); err != nil {
		return err
	}

	// 在记录每次对账尝试时收集失败信息
	var failures []error

	for _, snapshot := range items {
		if ctx.Err() != nil {
			failures = append(failures, alipayCheckFailure(snapshot.ID, "identity.alipay.reconcile", ctx.Err()))
			break
		}

		started := time.Now().UTC()
		// 记录尝试过程，无需替换最近已完成的结果
		if err := storeAlipayCheck(ctx, owner, &snapshot, "", started); err != nil {
			failures = append(failures, alipayCheckFailure(snapshot.ID, "identity.alipay.reconcile.attempt", err))
			break
		}

		result, err := p.checkAlipayGrant(ctx, &snapshot)
		if err != nil {
			failures = append(failures, alipayCheckFailure(snapshot.ID, "identity.alipay.reconcile.query", err))
		}

		if err := storeAlipayCheck(ctx, owner, &snapshot, result, started); err != nil {
			failures = append(failures, alipayCheckFailure(snapshot.ID, "identity.alipay.reconcile.store", err))
			break
		}
	}
	return apperrors.WithCause(apperrors.ErrPlatformUnavailable, errors.Join(failures...))
}

// checkAlipayGrant 查询平台并验证其结果属于该连接
func (p *AlipayPlatform) checkAlipayGrant(ctx context.Context, snapshot *Connection) (string, error) {
	grant, err := OpenConnectionGrant(snapshot)
	if err != nil {
		return "unavailable", err
	}
	if grant.Alipay == nil {
		return "unavailable", apperrors.ErrPlatformUnavailable
	}
	status, err := p.CheckDelegatedAuthorisation(ctx, grant.Alipay.Token)
	if err != nil {
		return "unavailable", err
	}

	// 平台返回的应用标识须与本地连接一致，匹配后才能采用该授权状态
	if status.AppID != snapshot.AppID {
		return "unavailable", apperrors.ErrPlatformRejected
	}
	if status.Valid {
		return "valid", nil
	}
	return "invalid", nil
}

// alipayCheckFailure 保持连接和操作的结构化对账诊断
func alipayCheckFailure(id, operation string, err error) error {
	return apperrors.WithResourceID(apperrors.WithContext(apperrors.WithCause(apperrors.ErrPlatformUnavailable, err), operation), id)
}

// storeAlipayCheck 持续尝试记录时间戳以及任何已完成的结果
func storeAlipayCheck(ctx context.Context, owner string, snapshot *Connection, result string, started time.Time) error {
	return database.TransactSQL(ctx, database.ForContext(ctx).DB().DB, nil, func(tx database.Transaction) error {
		return recordAlipayCheck(ctx, tx, owner, snapshot, result, started)
	})
}

// recordAlipayCheck 在重新检查当前授权后，更新尝试或结果
func recordAlipayCheck(ctx context.Context, tx database.Transaction, owner string, snapshot *Connection, result string, started time.Time) error {
	// 在锁定当前授权权限之前，防止快照被替换成租约
	if err := lockReconciliationLease(ctx, tx, owner); err != nil {
		return err
	}
	current, err := lockAlipayCheck(ctx, tx, snapshot)
	if err != nil || !current {
		return err
	}

	if result == "" {
		_, err := database.ExecBuilder(ctx, tx, builder.Postgres().Update(builder.Eq{"last_checked_at": started}).
			From("platform_connections").Where(builder.Eq{"id": snapshot.ID}))
		return err
	}

	if result == "invalid" {
		if err := revokePlatformGrant(ctx, tx, "alipay", snapshot.ComponentAppID, snapshot.AppID, started, ""); err != nil {
			return err
		}
	}

	_, err = database.ExecBuilder(ctx, tx, builder.Postgres().
		Update(builder.Eq{"last_checked_at": started, "last_check_result": result}).
		From("platform_connections").Where(builder.Eq{"id": snapshot.ID}))
	return err
}

// lockAlipayCheck 锁定组件并拒绝替换或非活动的授权快照
func lockAlipayCheck(ctx context.Context, tx database.Transaction, snapshot *Connection) (bool, error) {
	if _, err := tx.ExecContext(
		ctx,
		"INSERT INTO platform_components(platform,component_app_id) VALUES('alipay',$1) ON CONFLICT DO NOTHING",
		snapshot.ComponentAppID,
	); err != nil {
		return false, err
	}

	var component string

	if err := tx.QueryRowContext(
		ctx,
		"SELECT component_app_id FROM platform_components WHERE platform='alipay' AND component_app_id=$1 FOR UPDATE",
		snapshot.ComponentAppID,
	).Scan(
		&component,
	); err != nil {
		return false, err
	}

	var epoch int64
	var sealed, status, mode string
	const query = "SELECT authority_epoch,sealed_credentials,status,access_mode FROM platform_connections WHERE id=$1 FOR UPDATE"
	err := tx.QueryRowContext(ctx, query, snapshot.ID).Scan(
		&epoch,
		&sealed,
		&status,
		&mode,
	)

	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}

	if err != nil {
		return false, err
	}
	// 拒绝过期的权限有效期，并替换或处理不活跃的凭据
	if mode != "delegated" || epoch != snapshot.AuthorityEpoch || sealed != snapshot.SealedCredentials || status != "authorized" && status != "active" {
		return false, nil
	}

	return true, nil
}
