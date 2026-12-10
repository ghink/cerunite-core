package repository

import (
	"context"
	"database/sql"
	"errors"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"go.gh.ink/toolbox/data"
	"xorm.io/builder"
)

// LockTokenFamily 串行处理凭据轮换和撤销整个凭据族的决定
func LockTokenFamily(ctx context.Context, tx database.Transaction, family string) error {
	_, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", data.StrConcat("oidc-family:", family))
	return err
}

// TokenFamilyBlocked 报告是否待处理或已完成的重放意图阻塞了凭据族
func TokenFamilyBlocked(ctx context.Context, db database.Transaction, family string) (bool, error) {
	var blocked bool
	err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM oidc_family_revocations WHERE family=$1)", family).Scan(&blocked)
	return blocked, err
}

// QueueTokenFamilyRevocation 在调用者的家庭锁下记录重放意图
func QueueTokenFamilyRevocation(ctx context.Context, tx database.Transaction, family string) error {
	_, err := tx.ExecContext(ctx, "INSERT INTO oidc_family_revocations(family) VALUES($1) ON CONFLICT(family) DO NOTHING", family)
	return err
}

// RevokeTokenFamily 锁定所有者，撤销凭据，并完成任何已记录的意图
func RevokeTokenFamily(ctx context.Context, tx database.Transaction, family string) error {
	var userID string
	const query = `SELECT id FROM users WHERE uid=(SELECT subject
		FROM oidc_refresh WHERE family=$1 UNION SELECT subject
		FROM oidc_tokens WHERE family=$1 LIMIT 1)
		FOR UPDATE`
	err := tx.QueryRowContext(ctx, query, family).Scan(&userID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil {
		scope := TokenGrantScope{Family: &family, IncludeRevoked: true}
		if _, err := RevokeTokenGrants(ctx, tx, scope); err != nil {
			return err
		}
	}
	_, err = database.ExecBuilder(ctx, tx, builder.Postgres().Update(builder.Eq{"completed_at": builder.Expr("clock_timestamp()")}).
		From("oidc_family_revocations").
		Where(builder.And(builder.Eq{"family": family}, builder.Expr("completed_at IS NULL"))))
	return err
}

// ClaimTokenFamilyRevocations 在下一个重试窗口之前保留一个有限制的批次
func ClaimTokenFamilyRevocations(ctx context.Context, db database.Transaction) ([]string, error) {
	const query = `WITH pending AS (
 SELECT family FROM oidc_family_revocations
 WHERE completed_at IS NULL AND next_attempt_at <= clock_timestamp()
 ORDER BY next_attempt_at, requested_at LIMIT 10 FOR UPDATE SKIP LOCKED
)
UPDATE oidc_family_revocations AS r
 SET next_attempt_at = clock_timestamp() + interval '30 seconds'
 FROM pending WHERE r.family = pending.family RETURNING r.family`
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	// 只返回本批领取的令牌族，后续撤销工作可以分批继续
	families := make([]string, 0, 10)
	for rows.Next() {
		var family string
		if err := rows.Scan(&family); err != nil {
			return nil, err
		}
		families = append(families, family)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return families, nil
}
