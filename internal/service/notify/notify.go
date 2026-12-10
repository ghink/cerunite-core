// Package notify 构建并发送本地化的账号信息
package notify

import (
	"context"
	"errors"
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n/content"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
)

// Code 在不记录代码的目的地或内容的情况下交付代码
func Code(ctx context.Context, to, purpose, code, ip, clientID string) error {
	// 选择用于原生关联的联系验证模板
	if purpose == "mini_link" {
		purpose = "contact"
	}

	// 选择用于确认已登录账号的登录模板
	if purpose == "reauth" {
		purpose = "login"
	}

	if strings.Contains(to, "@") {
		return emailCode(ctx, to, purpose, code, clientID)
	}
	return sms(ctx, to, purpose, code, ip, clientID)
}

// emailCode 根据所选模板生成验证邮件
func emailCode(ctx context.Context, to, purpose, code, clientID string) error {
	p := policy.Defaults()
	if database.ForContext(ctx) != nil {
		var e error
		p, e = policy.ForApplication(ctx, clientID)
		if e != nil {
			return e
		}
	}
	subject, body := RenderCode(p, content.Preferred(ctx, p.DefaultLocale), purpose, code)
	return SendEmailFor(ctx, p.MessageRoutes.Email[purpose], to, subject, body)
}

// SendEmailFor 通过记录中的连接器发送纯文本邮件，并保留原发件人
func SendEmailFor(ctx context.Context, id, to, subject, body string) error {
	cfg, err := connector.SMTPFor(ctx, id)
	if errors.Is(err, apperrors.ErrConnectorNotConfigured) || errors.Is(err, apperrors.ErrConnectorNotFound) {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrMailNotConfigured, err), "message.email")
	}
	if err != nil {
		return apperrors.WithContext(err, "message.email")
	}
	return sendSMTP(ctx, cfg, to, subject, body)
}

// sendSMTP 通过配置的 SMTP 连接器发送消息
func sendSMTP(ctx context.Context, cfg connector.SMTPConfig, to, subject, body string) error {
	if err := deliverSMTP(ctx, cfg, to, subject, body); err != nil {
		cause := errors.Join(err, ctx.Err())
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrMailDelivery, cause), "message.smtp")
	}
	return nil
}
