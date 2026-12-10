package apperrors

import (
	"unicode"

	"go.gh.ink/toolbox/data"
)

// ErrMailAuthenticationUnsupported 无法识别支持身份验证的 SMTP 服务器
var ErrMailAuthenticationUnsupported = newFault(
	"mail_authentication_unsupported", KindInternal, "smtp server offers no supported authentication mechanism",
)

// ErrWebhookEventUnsupported 在事件目录之外识别一个 Webhook 订阅条目
var ErrWebhookEventUnsupported = newFault("webhook_event_unsupported", KindInvalid, "webhook event subscription is not supported")

// RejectedValueError 标识配置字段和未能通过验证的条目
type RejectedValueError struct {
	// Field 标识包含被拒绝条目的配置字段
	Field string
	// Value 保留拒绝的条目，限制为可打印的字符
	Value string
	cause error
}

// Error 返回稳定的验证失败信息
func (e *RejectedValueError) Error() string { return e.cause.Error() }

// Unwrap 保留原有类别和结构化上下文
func (e *RejectedValueError) Unwrap() error { return e.cause }

// WithRejectedValue 记录哪个非机密配置字段的条目被拒绝了
func WithRejectedValue(err error, field, value string) error {
	if err == nil || field == "" || identifier(field) != field {
		return err
	}

	return &RejectedValueError{Field: field, Value: printable(value, 80), cause: WithContext(err, data.StrConcat("validation.", field))}
}

// printable 处理被拒绝的条目，并替换那些不可见的字符
func printable(value string, limit int) string {
	runes := []rune(value)
	if len(runes) > limit {
		runes = append(runes[:limit], '…')
	}

	for index, r := range runes {
		if !unicode.IsPrint(r) {
			runes[index] = '�'
		}
	}
	return string(runes)
}

// ErrBackgroundTaskPanic 标识一个以恐慌结束的预定任务或投递尝试
var ErrBackgroundTaskPanic = newFault("background_task_panic", KindInternal, "background task panicked")

// ErrMailRejected 标识邮件服务器永久拒绝的邮件
var ErrMailRejected = newFault("mail_rejected", KindInternal, "mail server permanently refused the message")

// ErrDeliveryKindUnsupported 该操作标识了一个排队任务，在该版本中该任务的发送方不存在
var ErrDeliveryKindUnsupported = newFault("delivery_kind_unsupported", KindInternal, "delivery job kind is not supported")

// ErrWebhookSigningSecretMissing 无法识别可用的签名密钥的 Webhook 连接器
var ErrWebhookSigningSecretMissing = newFault("webhook_signing_secret_missing", KindInternal, "webhook signing secret is missing or too short")

// ErrConnectorCredentialsRequired 标识是否将存储的凭据发送到新的地址
var ErrConnectorCredentialsRequired = newFault(
	"connector_credentials_required", KindInvalid, "changing the connector destination requires its credentials again",
)
