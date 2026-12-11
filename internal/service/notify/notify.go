// Package notify 构建并发送本地化的账号信息
package notify

import (
	"context"
	"errors"
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n/content"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
)

// Email 保存已经渲染的邮件主题、纯文本和可选 HTML 正文
type Email struct {
	// Subject 是邮件主题
	Subject string
	// Text 供纯文本阅读器显示
	Text string
	// HTML 供支持富文本的阅读器显示
	HTML string
}

// CodeDelivery 保存投递渠道、连接器和网关结果，不持有验证码或收件人
type CodeDelivery struct {
	// Channel 区分邮件和短信
	Channel string
	// ConnectorID 标识实际选择的发送方
	ConnectorID string
	// EventID 用于关联短信网关请求，与登录挑战相互独立
	EventID string
	// Status 是网关返回的 HTTP 状态，SMTP 不使用该字段
	Status int
}

// Code 同步发送验证码并返回可写入投递记录的元数据
func Code(ctx context.Context, to, purpose, code, ip, clientID string) (CodeDelivery, error) {
	attempt := CodeDelivery{Channel: "sms", EventID: security.Token()}
	if strings.Contains(to, "@") {
		attempt.Channel = "email"
	}
	switch purpose {
	case "mini_link":
		purpose = "contact"
	case "reauth":
		purpose = "login"
	}

	p := policy.Defaults()
	if database.ForContext(ctx) != nil {
		var err error
		p, err = policy.ForApplication(ctx, clientID)
		if err != nil {
			return attempt, err
		}
	}

	// 路由和模板来自同一份应用配置，日志标明实际选用的连接器
	locale := content.Preferred(ctx, p.DefaultLocale)
	if attempt.Channel == "email" {
		attempt.ConnectorID = p.MessageRoutes.Email[purpose]
		if attempt.ConnectorID == "" {
			return attempt, apperrors.WithCause(apperrors.ErrMailNotConfigured, apperrors.ErrConnectorNotConfigured)
		}
		mail, err := RenderCode(p, locale, purpose, code)
		if err != nil {
			return attempt, err
		}
		return attempt, SendEmailFor(ctx, attempt.ConnectorID, to, mail)
	}

	attempt.ConnectorID = p.MessageRoutes.SMS[purpose]
	if attempt.ConnectorID == "" {
		return attempt, apperrors.WithCause(apperrors.ErrSMSNotRetryable, apperrors.ErrConnectorNotConfigured)
	}
	message, err := NewSMS(p, attempt.ConnectorID, locale, purpose, to, map[string]string{"code": code, "minutes": "10"})
	if err != nil {
		return attempt, err
	}
	message.IP = ip
	attempt.EventID = message.ID
	attempt.Status, err = SendSMS(ctx, message)
	return attempt, err
}

// SendEmailFor 通过指定的连接器发送邮件
func SendEmailFor(ctx context.Context, id, to string, mail Email) error {
	cfg, err := connector.SMTPFor(ctx, id)
	if errors.Is(err, apperrors.ErrConnectorNotConfigured) || errors.Is(err, apperrors.ErrConnectorNotFound) {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrMailNotConfigured, err), "message.email")
	}
	if err != nil {
		return apperrors.WithContext(err, "message.email")
	}
	return sendSMTP(ctx, cfg, to, mail)
}

// sendSMTP 通过配置的 SMTP 连接器发送消息
func sendSMTP(ctx context.Context, cfg connector.SMTPConfig, to string, mail Email) error {
	if err := deliverSMTP(ctx, cfg, to, mail); err != nil {
		cause := errors.Join(err, ctx.Err())
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrMailDelivery, cause), "message.smtp")
	}
	return nil
}
