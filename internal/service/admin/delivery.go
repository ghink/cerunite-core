package admin

import (
	"context"
	"strconv"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"

	"go.gh.ink/json"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"git.ghink.net/ghink/cerunite-core/internal/service/events"
	"git.ghink.net/ghink/cerunite-core/internal/service/notify"
	oidcsvc "git.ghink.net/ghink/cerunite-core/internal/service/oidc"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
)

// lockWriterAuthority 在独立资源发生变化时，保留已认证的操作者
func lockWriterAuthority(tx *xorm.Session, authority accountMutationAuthority) (*model.User, error) {
	if authority.lockMachine != nil {
		return nil, authority.lockMachine(tx)
	}

	return authority.browser.Lock(tx)
}

// QueueTestWebhook 为配置的 Webhook 排队一个测试事件
func QueueTestWebhook(ctx context.Context, engine *xorm.Engine, source OperationAuthority, id string) error {
	e := writeOperation(ctx, engine, source, auditevent.AdminWebhookTest, id, func(tx *xorm.Session, _ *model.User) error {
		var ep connector.Record
		ok, e := tx.ID(id).Get(&ep)

		if e != nil {
			return e
		}

		if !ok {
			return apperrors.ErrResourceNotFound
		}

		if !ep.Enabled || ep.Kind != "webhook" {
			return apperrors.ErrWebhookNotEnabled
		}

		// 为测试事件分配独立标识并放入投递队列，由正常的投递任务实际发送
		eventID := security.Token()
		now, e := database.WallClock(tx)
		if e != nil {
			return e
		}
		raw, e := json.Marshal(map[string]any{"id": eventID, "type": "webhook.test", "created_at": now, "data": map[string]any{}})
		if e != nil {
			return e
		}
		_, e = tx.Table("delivery_jobs").
			Insert(map[string]any{
				"kind":        "webhook",
				"endpoint_id": id,
				"event_id":    eventID,
				"payload":     string(raw),
			})
		return e
	})

	return resourceFailure(e, "admin.webhook.test", id)
}

// delivery 保存已隐去的工作元数据，用于投递历史记录
type delivery struct {
	ID            int64     `xorm:"'id'" json:"id"`
	Kind          string    `json:"kind"`
	Purpose       string    `json:"purpose,omitempty"`
	EndpointID    *string   `xorm:"'endpoint_id'" json:"endpoint_id"`
	EventID       string    `xorm:"'event_id'" json:"event_id"`
	Attempts      int       `json:"attempts"`
	State         string    `json:"state"`
	LastStatus    int       `json:"last_status"`
	LastResult    string    `json:"last_result"`
	NextAttemptAt time.Time `json:"next_attempt_at"`
	CreatedAt     time.Time `json:"created_at"`
}

// deliveryConnectorColumn 兼顾事件目标外键与邮件、短信保存的连接器标识
const deliveryConnectorColumn = `COALESCE(endpoint_id, CASE WHEN kind IN ('email','sms') THEN NULLIF(payload->>'connector_id','') END)`

// ListDeliveries 读取一页通知投递结果
func ListDeliveries(ctx context.Context, engine *xorm.Engine, p model.Page, endpointID, state string) ([]delivery, int64, error) {
	s := engine.Context(ctx).Table("delivery_jobs").
		Select(data.StrConcat("id,kind,", deliveryConnectorColumn, " AS endpoint_id,",
			"CASE WHEN kind IN ('email','sms') THEN COALESCE(payload->>'purpose','') ELSE '' END AS purpose,",
			"event_id,attempts,state,last_status,last_result,next_attempt_at,created_at"))
	defer s.Close()

	if endpointID != "" {
		s.Where(data.StrConcat(deliveryConnectorColumn, "=?"), endpointID)
	}

	if state != "" {
		s.And("state=?", state)
	}

	items := []delivery{}
	total, e := s.Desc("id").Limit(p.Size, p.Offset()).FindAndCount(&items)

	return items, total, apperrors.WithContext(e, "admin.delivery.list")
}

// RetryDelivery 重新请求失败的通知投递
func RetryDelivery(ctx context.Context, engine *xorm.Engine, source OperationAuthority, id int64) error {
	target := strconv.FormatInt(id, 10)
	err := writeOperation(ctx, engine, source, auditevent.AdminDeliveryRetried, target, func(tx *xorm.Session, _ *model.User) error {
		n, e := tx.Table("delivery_jobs").Where("id=? AND state='failed'", id).
			And("(kind NOT IN ('email','sms') OR COALESCE(payload->>'purpose','') IN ('','test'))").
			SetExpr("next_attempt_at", "now()").SetExpr("updated_at", "now()").
			Update(map[string]any{"state": "pending", "attempts": 0})

		if e != nil {
			return e
		}

		// 未更新任何投递任务，说明任务此时已不符合重试条件
		if n == 0 {
			return apperrors.ErrDeliveryRetryRejected
		}

		return nil
	})

	return resourceFailure(err, "admin.delivery.retry", target)
}

// QueueTestEmail 将测试邮件排队发送给当前管理员
func QueueTestEmail(ctx context.Context, engine *xorm.Engine, source OperationAuthority, connectorID string) error {
	id, err := testSender(ctx, engine, connectorID, "email")
	if err != nil {
		return err
	}

	e := writeOperation(ctx, engine, source, auditevent.AdminNotificationTest, "instance", func(tx *xorm.Session, u *model.User) error {
		if u.Email == nil {
			return apperrors.ErrAdministratorEmailRequired
		}

		p, err := policy.GetIn(ctx, tx)
		if err != nil {
			return err
		}

		// 用未关联登录挑战的测试码，验证管理员保存的邮件模板
		locale := i18n.Locale(ctx, p.DefaultLocale)
		mail, err := notify.RenderCode(p, locale, "test", security.Code())
		if err != nil {
			return err
		}
		intro := i18n.Text(locale, "这是一封账号中心测试邮件。测试码不能用于登录。", "This is an account centre test. The test code cannot be used to sign in.")
		return events.QueueTestMail(tx, events.Mail{
			ConnectorID: id, Purpose: "security", To: *u.Email,
			Subject: mail.Subject, Body: data.StrConcat(intro, "\n\n", mail.Text), HTML: mail.HTML,
		})
	})

	return resourceFailure(e, "admin.delivery.email.test", id)
}

// QueueTestSMS 向当前管理员排队发送测试短信
func QueueTestSMS(ctx context.Context, engine *xorm.Engine, source OperationAuthority, connectorID string) error {
	id, err := testSender(ctx, engine, connectorID, "sms")
	if err != nil {
		return err
	}

	err = writeOperation(ctx, engine, source, auditevent.AdminSMSNotificationTest, "instance", func(tx *xorm.Session, u *model.User) error {
		if u.Phone == nil {
			return apperrors.ErrAdministratorPhoneRequired
		}
		return queueTestSMS(ctx, tx, id, *u.Phone)
	})
	return resourceFailure(err, "admin.delivery.sms.test", id)
}

// queueTestSMS 在审计事务中处理和排队配置好的测试消息
func queueTestSMS(ctx context.Context, tx *xorm.Session, connectorID, phone string) error {
	p, err := policy.GetIn(ctx, tx)
	if err != nil {
		return err
	}
	record, err := connector.GetIn(ctx, tx, connectorID)
	if err != nil {
		return err
	}

	locale := i18n.Locale(ctx, p.DefaultLocale)
	var message notify.SMS
	if record.Kind == "sms" && connector.String(record.Configuration, "webhook_format") == "logto" {
		// 测试码只用于检查投递，不建立可登录或绑定账号的验证码挑战
		message, err = notify.NewSMS(p, connectorID, locale, "contact", phone, map[string]string{"code": security.Code(), "minutes": "10"})
	} else {
		now, timeErr := database.WallClock(tx)
		if timeErr != nil {
			return timeErr
		}
		message, err = notify.NewSMS(p, connectorID, locale, "security", phone, map[string]string{
			"event": auditevent.AdminSMSNotificationTest, "time": now.Format(time.RFC3339),
			"message": i18n.Text(locale, "这是一条账号中心测试短信，账号凭据没有变更。", "This is an account centre SMS delivery test. No credentials were changed."),
		})
	}
	if err != nil {
		return err
	}
	return events.QueueTestSMS(tx, message)
}

// SigningKeys 列出公开的签名密钥信息
func SigningKeys() map[string]any { return oidcsvc.SigningKeyInfo() }

// ReloadSigningKeys 在持久授权后重新加载配置的验证和签名密钥
func ReloadSigningKeys(ctx context.Context, engine *xorm.Engine, source OperationAuthority) (map[string]any, error) {
	e := oidcsvc.ReloadSigningKeysAfter(func() error {
		err := writeOperation(ctx, engine, source, auditevent.AdminSigningKeysReloadAuthorised, "instance",
			func(_ *xorm.Session, _ *model.User) error { return nil })
		return database.QueryFailure(err, "admin.keys.authorise")
	})

	if e != nil {
		return nil, apperrors.WithContext(e, "admin.keys.reload")
	}
	return SigningKeys(), nil
}

// testSender 解决明确选择的测试连接器或安全发送方
func testSender(ctx context.Context, engine *xorm.Engine, id, channel string) (string, error) {
	if id == "" {
		return connector.DeliveryIDWithEngine(ctx, engine, channel, "security", "")
	}
	tx := engine.Context(ctx)
	defer tx.Close()
	record, err := connector.GetIn(ctx, tx, id)
	if err != nil {
		return "", apperrors.WithContext(apperrors.Rejected(apperrors.ErrMessageRoutesInvalid, err), "admin.test_sender")
	}

	if record.Capability != channel || !record.Enabled {
		return "", resourceFailure(apperrors.ErrMessageRoutesInvalid, "admin.test_sender", id)
	}

	return id, nil
}
