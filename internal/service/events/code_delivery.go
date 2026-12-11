package events

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/infra/logger"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/notify"
	"go.gh.ink/json"
)

// DeliverCode 同步发送验证码，记录渠道和结果，保留登录请求原有的错误反馈
func DeliverCode(ctx context.Context, to, purpose, code, ip, clientID string) error {
	attempt, sendErr := notify.Code(ctx, to, purpose, code, ip, clientID)
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if err := recordCodeDelivery(saveCtx, attempt, purpose, sendErr); err != nil {
		// 网关已经接收的验证码仍然有效，记录写入失败由运维日志单独报告
		fault := apperrors.WithContext(apperrors.WithCause(apperrors.ErrDeliveryQueue, err), "delivery.code.record")
		logger.L.Warn("verification delivery record could not be saved", logger.FailureFields(fault)...)
	}
	return sendErr
}

// recordCodeDelivery 只写入已结束的投递，不保存可供重发的正文或账号标识
func recordCodeDelivery(ctx context.Context, attempt notify.CodeDelivery, purpose string, sendErr error) error {
	engine := database.ForContext(ctx)
	if engine == nil {
		return apperrors.ErrDatabaseUnavailable
	}
	switch purpose {
	case "login", "register", "reset", "contact", "reauth", "mini_link":
	default:
		purpose = "verification"
	}
	metadata, err := json.Marshal(map[string]string{"purpose": purpose, "connector_id": attempt.ConnectorID})
	if err != nil {
		return err
	}

	state := "delivered"
	if sendErr != nil {
		state = "failed"
	}
	_, err = engine.Context(ctx).Table("delivery_jobs").Insert(map[string]any{
		"kind": attempt.Channel, "event_id": attempt.EventID, "payload": string(metadata),
		"attempts": 1, "state": state, "last_status": attempt.Status, "last_result": deliveryResult(sendErr, attempt.Status),
	})
	return err
}
