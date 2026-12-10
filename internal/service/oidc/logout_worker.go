package oidc

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"xorm.io/builder"
)

// drainLogout 使用四个工作协程共同领取最多十项任务，待全部协程结束后返回
func (s *Storage) drainLogout(ctx context.Context, client *http.Client) error {
	workersCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var budget atomic.Int64
	var workers sync.WaitGroup
	var first sync.Once
	var failure error

	// 退出通知由多个工作协程共享处理额度，首个失败会通知其他协程停止
	for range 4 {
		workers.Go(func() {

			if err := s.runLogoutWorker(workersCtx, client, &budget); err != nil {
				first.Do(func() { failure = err; cancel() })
			}
		})
	}

	workers.Wait()

	if failure != nil {
		return failure
	}

	return ctx.Err()
}

// runLogoutWorker 领取待处理的接收方任务，直到批次额度用完或上下文结束
func (s *Storage) runLogoutWorker(ctx context.Context, client *http.Client, budget *atomic.Int64) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		if budget.Add(1) > 10 {
			budget.Add(-1)
			return nil
		}

		job, err := claimLogout(ctx)

		if errors.Is(err, sql.ErrNoRows) {
			budget.Add(-1)
			return nil
		}

		if err != nil {
			return err
		}

		if err = s.processLogout(ctx, job, client); err != nil {
			return err
		}
	}
}

// processLogout 限制向单个接收方投递的用时，调度器取消时保留重试次数
func (s *Storage) processLogout(ctx context.Context, job *logoutJob, client *http.Client) error {
	state, result, interrupted := "failed", "attempt_limit", 0

	if err := ctx.Err(); err != nil {
		state, result, interrupted = "pending", "interrupted", 1
	} else if job.Attempts <= 8 {
		requestCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		state, result = s.deliverLogout(requestCtx, job, client)

		// 退还因取消而中断的查询或投递次数，保留接收方已返回的结果
		if (result == "database" || result == "network") && sameCancellation(ctx.Err(), requestCtx.Err()) {
			result, interrupted = "interrupted", 1
		}
		cancel()
	}

	attempts := job.Attempts - interrupted

	if state == "pending" && attempts >= 8 {
		state = "failed"
	}

	delay := time.Duration(1<<min(attempts, 7)) * 5 * time.Second

	if interrupted > 0 {
		delay = 5 * time.Second
	}

	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	update := builder.Postgres().Update(builder.Eq{
		"state": state, "last_result": result, "attempts": min(attempts, 8), "lease_until": nil, "lease_token": "",
		"next_attempt_at": builder.Expr("clock_timestamp() + ? * interval '1 second'", int64(delay/time.Second)),
		"updated_at":      builder.Expr("clock_timestamp()"),
	}).From("oidc_logout_jobs").Where(builder.Eq{"id": job.ID, "lease_token": job.Lease})
	_, err := database.ForContext(ctx).Context(saveCtx).Exec(update)

	if err != nil {
		return logoutQueueFailure(saveCtx, err, "oidc.logout.finish")
	}

	return nil
}

// sameCancellation 判断调度器和请求是否同因取消或同因超时而停止
func sameCancellation(parent, request error) bool {
	return errors.Is(parent, context.Canceled) && errors.Is(request, context.Canceled) ||
		errors.Is(parent, context.DeadlineExceeded) && errors.Is(request, context.DeadlineExceeded)
}
