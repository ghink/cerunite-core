package oidc

import (
	"context"
	"database/sql"
	"errors"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
)

// claimLogout 以原子操作领取一个到期任务，排除应用或接收地址与在途任务冲突的候选项
func claimLogout(ctx context.Context) (*logoutJob, error) {
	var job *logoutJob
	operation := "oidc.logout.claim.begin"

	// 回调中的数据库步骤共用同一事务，返回错误时整笔操作回滚
	err := database.TransactSQL(ctx, database.ForContext(ctx).DB().DB, &sql.TxOptions{Isolation: sql.LevelReadCommitted}, func(tx database.Transaction) error {
		// 在查询获取新的读提交快照之前，先获取声明锁
		operation = "oidc.logout.claim.lock"
		if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('oidc-logout-claim/v1',0))"); err != nil {
			return err
		}

		operation = "oidc.logout.claim.read"
		job = &logoutJob{Lease: security.Token()}
		err := tx.QueryRowContext(ctx, `WITH candidate AS (
	  SELECT q.id FROM oidc_logout_jobs q
	  WHERE ((q.state='pending' AND q.next_attempt_at<=clock_timestamp())
	   OR (q.state='processing' AND (q.lease_until IS NULL OR q.lease_until<=clock_timestamp())))
	  AND NOT EXISTS(SELECT 1 FROM oidc_logout_jobs active WHERE active.state='processing'
	   AND active.lease_until>clock_timestamp() AND (active.client_id=q.client_id OR active.endpoint=q.endpoint))
	  AND NOT EXISTS(SELECT 1 FROM oidc_logout_jobs recent WHERE recent.endpoint=q.endpoint
	   AND recent.state IN ('pending','failed') AND recent.updated_at>clock_timestamp()-interval '10 seconds'
	   AND (recent.last_result IN ('network','http_408','http_429') OR recent.last_result ~ '^http_5[0-9]{2}$'))
	  ORDER BY q.next_attempt_at,q.id FOR UPDATE OF q SKIP LOCKED LIMIT 1
	 ) UPDATE oidc_logout_jobs j SET state='processing',attempts=attempts+1,
	  lease_until=clock_timestamp()+interval '1 minute',lease_token=$1,updated_at=clock_timestamp()
	 FROM candidate c WHERE j.id=c.id
	 RETURNING j.id,j.sid,j.subject,j.client_id,j.logout_version,j.endpoint,j.attempts`, job.Lease).
			Scan(&job.ID, &job.SID, &job.Subject, &job.ClientID, &job.Version, &job.Endpoint, &job.Attempts)

		if err != nil {
			return err
		}
		operation = "oidc.logout.claim.commit"
		return nil
	})
	if err != nil {
		if operation == "oidc.logout.claim.read" && errors.Is(err, sql.ErrNoRows) {
			return nil, sql.ErrNoRows
		}
		return nil, logoutQueueFailure(ctx, err, operation)
	}
	return job, nil
}

// logoutQueueFailure 为调度器的单一日志保留失败队列操作的原因
func logoutQueueFailure(ctx context.Context, err error, operation string) error {
	return apperrors.WithContext(apperrors.WithCause(apperrors.ErrServiceUnavailable, errors.Join(err, ctx.Err())), operation)
}
