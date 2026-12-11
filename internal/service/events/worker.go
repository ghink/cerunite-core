package events

// cspell:ignore Decr

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"runtime/debug"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"

	"github.com/lib/pq"
	"go.uber.org/zap"
	"xorm.io/builder"
)

// attemptLimit 在尝试多次投递后作业失败的次数
const attemptLimit = 8

// messageKinds 列出此版本可以发送的电子邮件和短信任务类型
var messageKinds = []string{"email", "security", "sms", "security_sms"}

// webhookKinds 列出此版本可以发送的应用程序事件作业类型
var webhookKinds = []string{"webhook"}

// claimStatement 释放给定类型中，且启用了 Webhook 连接器的，最旧的到期任务
const claimStatement = `WITH candidate AS (
 SELECT j.id FROM delivery_jobs j LEFT JOIN connectors w ON w.id=j.endpoint_id
 WHERE (j.state='pending' AND j.next_attempt_at<=now() OR j.state='processing' AND j.lease_until<now())
 AND j.kind=ANY($2)
 AND (j.kind<>'webhook' OR w.enabled AND w.kind='webhook') ORDER BY j.id FOR UPDATE OF j SKIP LOCKED LIMIT 1)
 UPDATE delivery_jobs SET state='processing',lease_until=now()+interval '1 minute',lease_token=$1,attempts=attempts+1,updated_at=now()
 FROM candidate WHERE delivery_jobs.id=candidate.id
 RETURNING delivery_jobs.id,kind,COALESCE(endpoint_id,''),event_id,payload::text,attempts`

// cancelStatement 未能处理不再启用的 Webhook 连接器的未送达任务
const cancelStatement = `UPDATE delivery_jobs j SET state='failed',last_result='cancelled',lease_until=NULL,lease_token=NULL,updated_at=now()
 FROM connectors w WHERE w.id=j.endpoint_id AND j.kind='webhook' AND NOT (w.enabled AND w.kind='webhook')
 AND (j.state='pending' OR j.state='processing' AND j.lease_until<now())`

// job 使用证明其租约所有权的令牌，进行一种租赁投递
type job struct {
	cancelled                               bool
	ID                                      int64
	Kind, Endpoint, EventID, Payload, Lease string
	Attempts                                int
}

// dispatcher 发送一个租用任务，并在传输层有一个时返回 HTTP 状态
type dispatcher func(context.Context, *job) (int, error)

// claim 使用有期限的租约来领取下一个应交付的任务
func claim(ctx context.Context, webhooks bool) (*job, error) {
	kinds := messageKinds
	if webhooks {
		kinds = webhookKinds
	}
	j := &job{Lease: security.Token()}
	row := database.ForContext(ctx).DB().QueryRowContext(ctx, claimStatement, j.Lease, pq.Array(kinds))
	return j, row.Scan(&j.ID, &j.Kind, &j.Endpoint, &j.EventID, &j.Payload, &j.Attempts)
}

// Drain 处理两种投递类，以便进行明确的维护调用
func Drain(ctx context.Context) error {
	err := errors.Join(DrainMessages(ctx), DrainWebhooks(ctx))
	return apperrors.WithContext(apperrors.WithCause(apperrors.ErrDeliveryQueue, err), "delivery.drain")
}

// DrainMessages 处理一批有限的电子邮件和短信通知
func DrainMessages(ctx context.Context) error { return drainJobs(ctx, false, send) }

// DrainWebhooks 对禁用的目的地和进程的任务进行失败处理，并处理有限批次的应用事件
func DrainWebhooks(ctx context.Context) error {
	if err := cancelDisabledWebhooks(ctx); err != nil {
		return err
	}
	return drainJobs(ctx, true, send)
}

// cancelDisabledWebhooks 将已禁用 Webhook 连接器的未传递事件标记为失败
func cancelDisabledWebhooks(ctx context.Context) error {
	cancelCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	if _, err := database.ForContext(ctx).DB().ExecContext(cancelCtx, cancelStatement); err != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrDeliveryQueue, err), "delivery.cancel")
	}
	return nil
}

// drainJobs 租用一个投递类，并为每个任务分配独立的超时时间
func drainJobs(ctx context.Context, webhooks bool, dispatch dispatcher) error {
	for range 10 {
		if err := ctx.Err(); err != nil {
			return apperrors.WithContext(apperrors.WithCause(apperrors.ErrDeliveryQueue, err), "delivery.drain")
		}
		claimCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		j, err := claim(claimCtx, webhooks)
		cancel()
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return apperrors.WithContext(apperrors.WithCause(apperrors.ErrDeliveryQueue, err), "delivery.claim")
		}

		if err = deliverJob(ctx, j, dispatch); err != nil {
			return err
		}
	}
	return nil
}

// deliverJob 尝试发送一次通知，并独立于发送截止日期坚持其结果
func deliverJob(ctx context.Context, j *job, dispatch dispatcher) error {
	if ctx.Err() != nil {
		return releaseInterruptedJob(ctx, j)
	}
	attemptCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	status, diagnostics, deliveryErr := attempt(attemptCtx, j, dispatch)
	cancel()
	if status == 0 && deliveryErr != nil && ctx.Err() != nil && errors.Is(deliveryErr, ctx.Err()) {
		return releaseInterruptedJob(ctx, j)
	}

	state := outcomeState(j, status, deliveryErr)
	result := deliveryResult(deliveryErr, status)
	if j.cancelled {
		state, result = "cancelled", "cancelled"
	}
	if deliveryErr != nil {
		logDeliveryFailure(j, state, status, deliveryErr, diagnostics...)
	}

	// 发送结束后给数据库独立的超时，即使请求已取消也能保存投递结果
	saveCtx, cancelSave := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancelSave()
	if err := saveJobResult(saveCtx, j, state, result, status); err != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrDeliveryQueue, err), "delivery.save")
	}
	return nil
}

// saveJobResult 仅在仍持有租约时保存结果，并清除已送达或取消的消息正文
func saveJobResult(ctx context.Context, j *job, state, result string, status int) error {
	delaySeconds := 30 * (1 << min(j.Attempts, 10))
	fields := builder.Eq{
		"state": state, "last_result": result, "last_status": status, "lease_until": nil, "lease_token": nil,
		"attempts": builder.Expr("LEAST(attempts, ?)", attemptLimit), "updated_at": builder.Expr("statement_timestamp()"),
		"next_attempt_at": builder.Expr("statement_timestamp() + ?::int * interval '1 second'", delaySeconds),
	}
	if state == "delivered" || state == "cancelled" {
		fields["payload"] = builder.Expr(`CASE WHEN kind='webhook' THEN payload
			WHEN kind IN ('email','sms') AND payload->>'purpose'='test' THEN jsonb_build_object('purpose','test','connector_id',payload->>'connector_id')
			ELSE '{}'::jsonb END`)
	}
	update := builder.Postgres().Update(fields).From("delivery_jobs").Where(builder.Eq{"id": j.ID, "lease_token": j.Lease})
	_, err := database.ForContext(ctx).Context(ctx).Exec(update)
	return err
}

// releaseInterruptedJob 释放已拥有的租约并退还中断的尝试
func releaseInterruptedJob(ctx context.Context, j *job) error {
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if _, err := database.ForContext(ctx).Context(saveCtx).Table("delivery_jobs").
		Where("id=? AND lease_token=?", j.ID, j.Lease).Decr("attempts").
		SetExpr("next_attempt_at", "clock_timestamp()+interval '5 seconds'").
		SetExpr("updated_at", "clock_timestamp()").
		Update(map[string]any{
			"state":       "pending",
			"lease_until": nil,
			"lease_token": nil,
		}); err != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrDeliveryQueue, err), "delivery.release")
	}
	return nil
}

// attempt 发送一个任务，并将发送方出现的恐慌转换为带有诊断信息的失败尝试
func attempt(ctx context.Context, j *job, dispatch dispatcher) (status int, diagnostics []zap.Field, err error) {
	defer func() {
		value := recover()
		if value == nil {
			return
		}

		status, err = 0, apperrors.ErrBackgroundTaskPanic
		if cause, ok := value.(error); ok {
			err = apperrors.WithCause(apperrors.ErrBackgroundTaskPanic, cause)
		}
		diagnostics = []zap.Field{zap.String("panic_type", fmt.Sprintf("%T", value)), zap.ByteString("stack", debug.Stack())}
	}()
	status, err = dispatch(ctx, j)
	return status, nil, err
}

// outcomeState 在尝试一次后选择作业的存储状态
func outcomeState(j *job, status int, err error) string {
	if err == nil {
		return "delivered"
	}
	if j.Attempts >= attemptLimit || terminalFailure(j.Kind, status, err) {
		return "failed"
	}
	return "pending"
}

// terminalFaults 列出同一任务再次尝试无法更改的失败情况
var terminalFaults = []*apperrors.Fault{
	apperrors.ErrSMSNotRetryable, apperrors.ErrSMSJobInvalid, apperrors.ErrMailJobInvalid, apperrors.ErrSecurityNoticeInvalid,
	apperrors.ErrMailAddressInvalid, apperrors.ErrMailRejected, apperrors.ErrDeliveryKindUnsupported,
	apperrors.ErrDeliveryAttemptLimit, apperrors.ErrWebhookUnavailable, apperrors.ErrWebhookSigningSecretMissing,
	apperrors.ErrConnectorNotConfigured, apperrors.ErrConnectorNotFound,
}

// terminalFailure 是否不允许重复失败的尝试
func terminalFailure(kind string, status int, err error) bool {
	for _, fault := range terminalFaults {
		if errors.Is(err, fault) {
			return true
		}
	}
	sms := kind == "sms" || kind == "security_sms"
	return sms && status >= 300 && status < 500 && status != 408 && status != 429
}
