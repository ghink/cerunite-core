package repository

import (
	"context"
	stdjson "encoding/json"
	"strconv"
	"time"

	"go.gh.ink/toolbox/data"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"go.gh.ink/json/v2"
)

// WriteAudit 在调用者的事务中写入审计，并为成功事件创建匹配的投递任务
func WriteAudit(ctx context.Context, tx database.Transaction, record *model.Audit) error {
	// 无详情的事件写入空对象，有详情时保留嵌套字段里的 null 和空集合
	details := record.Details
	if details == nil {
		details = map[string]any{}
	}
	encoded, err := json.Marshal(details, stdjson.DefaultOptionsV1())
	if err != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrAuditPersistence, err), "audit.encode")
	}

	// 调用方未指定时间时由数据库取当前时间，未指定结果的事件记为成功
	var createdAt *time.Time
	if !record.CreatedAt.IsZero() {
		createdAt = &record.CreatedAt
	}
	outcome := record.Outcome
	if outcome == "" {
		outcome = "success"
	}
	const write = `INSERT INTO audits(actor,target,event,client_id,outcome,details,ip,request_id,user_agent,created_at) VALUES($1,$2,$3,
		$4,$5,$6::jsonb,$7,$8,$9,COALESCE($10,now())) RETURNING id,created_at`
	var id int64
	var at time.Time
	err = tx.QueryRowContext(ctx, write, record.Actor, record.Target, record.Event, record.ClientID, outcome,
		string(encoded), record.IP, record.RequestID, record.UserAgent, createdAt).Scan(&id, &at)
	if err != nil || outcome != "success" {
		return err
	}

	event := model.DeliveryEvent{
		ID: data.StrConcat("audit-", strconv.FormatInt(id, 10)), Type: record.Event, CreatedAt: at,
		Data: map[string]string{"actor_uid": record.Actor, "target_uid": record.Target, "client_id": record.ClientID, "outcome": outcome},
	}
	return queueAuditDeliveries(ctx, tx, event, record.Target)
}
