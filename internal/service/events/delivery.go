// Package events 在记录这些事件的事务之外，交付承诺的身份事件
package events

import (
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"go.gh.ink/json"

	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"git.ghink.net/ghink/cerunite-core/internal/service/notify"
	"xorm.io/xorm"
)

// Mail 包含排队电子邮件的目标和渲染内容
type Mail struct {
	// LinkHash 标识在投递时必须处于活动状态的单次使用链接
	LinkHash string `json:"link_hash,omitempty"`
	// ConnectorID 在消息排队时选择的电子邮件连接器
	ConnectorID string `json:"connector_id"`
	// Purpose 当没有连接器被固定时，选择消息路由
	Purpose string `json:"purpose"`
	// To 持有接收方地址
	To string `json:"to"`
	// Subject 显示渲染的主题行
	Subject string `json:"subject"`
	// Body 持有渲染后的纯文本内容
	Body string `json:"body"`
}

// QueueMail 加密一封电子邮件并将其排队，以便在调用者的事务中投递
func QueueMail(tx *xorm.Session, mail Mail) error {
	var err error
	mail.ConnectorID, err = queueConnector(tx, "email", mail.Purpose, mail.ConnectorID)
	if err != nil {
		return err
	}

	raw, e := json.Marshal(mail)
	if e != nil {
		return e
	}
	sealed, e := security.Seal(string(raw))
	if e != nil {
		return e
	}
	payload, _ := json.Marshal(map[string]string{"sealed": sealed})
	_, e = tx.Table("delivery_jobs").
		Insert(map[string]any{
			"kind":     "email",
			"event_id": security.Token(),
			"payload":  string(payload),
		})
	return e
}

// QueueSMS 加密并排队一条短信以待投递
func QueueSMS(tx *xorm.Session, message notify.SMS) error {
	selectedID, err := queueConnector(tx, "sms", message.Purpose, message.ConnectorID)
	if err != nil {
		return err
	}

	raw, err := json.Marshal(struct {
		notify.SMS
		ConnectorID string `json:"connector_id"`
	}{message, selectedID})
	if err != nil {
		return err
	}

	// 在写入存储前封装敏感值，后续使用时再打开
	sealed, err := security.Seal(string(raw))
	if err != nil {
		return err
	}
	payload, _ := json.Marshal(map[string]string{"sealed": sealed})
	_, err = tx.Table("delivery_jobs").
		Insert(map[string]any{
			"kind":     "sms",
			"event_id": message.ID,
			"payload":  string(payload),
		})
	return err
}

// queueConnector 在投递事务下连接一个已启用的连接器
func queueConnector(tx *xorm.Session, channel, purpose, id string) (string, error) {
	if purpose == "" {
		purpose = "default"
	}
	if id == "" {
		routes, err := repository.ReadMessageRoutes(tx, "")
		if err != nil {
			return "", err
		}
		id = routes.Instance.Connector(routes.Application, channel, purpose)
	}

	var selected connector.Record
	found, err := tx.SQL("SELECT * FROM connectors WHERE id=? AND capability=? AND enabled FOR SHARE", id, channel).Get(&selected)
	if err != nil {
		return "", err
	}
	if !found {
		return "", apperrors.ErrConnectorNotConfigured
	}
	return id, nil
}
