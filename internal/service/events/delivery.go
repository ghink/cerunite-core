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
	// HTML 保存排队时渲染的富文本正文
	HTML string `json:"html,omitempty"`
}

// QueueMail 加密邮件并在业务事务中加入投递队列
func QueueMail(tx *xorm.Session, mail Mail) error { return queueMail(tx, mail, false) }

// QueueTestMail 加密测试邮件，并在投递记录中标记测试用途
func QueueTestMail(tx *xorm.Session, mail Mail) error { return queueMail(tx, mail, true) }

// queueMail 在排队时确定发送方，确保真正发送时使用相同连接器
func queueMail(tx *xorm.Session, mail Mail, test bool) error {
	id, err := queueConnector(tx, "email", mail.Purpose, mail.ConnectorID)
	if err != nil {
		return err
	}
	mail.ConnectorID = id
	return queueMessage(tx, "email", id, security.Token(), mail, test)
}

// QueueSMS 加密短信并在业务事务中加入投递队列
func QueueSMS(tx *xorm.Session, message notify.SMS) error { return queueSMS(tx, message, false) }

// QueueTestSMS 加密测试短信，并在投递记录中标记测试用途
func QueueTestSMS(tx *xorm.Session, message notify.SMS) error { return queueSMS(tx, message, true) }

// queueSMS 将选定的连接器随短信快照保存
func queueSMS(tx *xorm.Session, message notify.SMS, test bool) error {
	id, err := queueConnector(tx, "sms", message.Purpose, message.ConnectorID)
	if err != nil {
		return err
	}
	return queueMessage(tx, "sms", id, message.ID, struct {
		notify.SMS
		ConnectorID string `json:"connector_id"`
	}{message, id}, test)
}

// queueMessage 加密收件人与正文，另存允许在管理界面显示的测试信息
func queueMessage(tx *xorm.Session, kind, connectorID, eventID string, message any, test bool) error {
	raw, err := json.Marshal(message)
	if err != nil {
		return err
	}
	sealed, err := security.Seal(string(raw))
	if err != nil {
		return err
	}

	envelope := map[string]string{"sealed": sealed}
	if test {
		envelope["purpose"], envelope["connector_id"] = "test", connectorID
	}
	payload, err := json.Marshal(envelope)
	if err != nil {
		return err
	}
	_, err = tx.Table("delivery_jobs").Insert(map[string]any{"kind": kind, "event_id": eventID, "payload": string(payload)})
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
		id = routes.Connector(channel, purpose)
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
