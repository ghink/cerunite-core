package identity

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
)

// acquireReconciliationLease 声明受限制的平台对账任务
func acquireReconciliationLease(ctx context.Context) (string, error) {
	owner := security.Token()
	var acquired string
	err := database.ForContext(ctx).DB().DB.QueryRowContext(ctx, `INSERT INTO platform_reconciliation_lease(id,owner,expires_at)
 VALUES(1,$1,clock_timestamp()+interval '30 seconds')
 ON CONFLICT(id) DO UPDATE SET owner=EXCLUDED.owner,expires_at=EXCLUDED.expires_at
 WHERE platform_reconciliation_lease.expires_at<=clock_timestamp()
 RETURNING owner`, owner).Scan(&acquired)

	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}

	return acquired, err
}

// lockReconciliationLease 防止结果写操作发生在过期的或被替换的任务所有权情况下
func lockReconciliationLease(ctx context.Context, tx database.Transaction, owner string) error {
	var current string

	// 对账结果写回前确认本节点仍持有未到期的租约，防止旧任务覆盖新结果
	err := tx.QueryRowContext(
		ctx,
		"SELECT owner FROM platform_reconciliation_lease WHERE id=1 AND owner=$1 AND expires_at>clock_timestamp() FOR SHARE",
		owner,
	).Scan(
		&current,
	)

	if errors.Is(err, sql.ErrNoRows) {
		return apperrors.WithContext(apperrors.ErrPlatformUnavailable, "platform.reconciliation.lease")
	}

	return err
}

// releaseReconciliationLease 仅转移调用者的任务所有权
func releaseReconciliationLease(ctx context.Context, owner string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	_, err := database.ForContext(ctx).Context(ctx).Table("platform_reconciliation_lease").
		Where("id=1 AND owner=?", owner).Delete()
	return err
}
