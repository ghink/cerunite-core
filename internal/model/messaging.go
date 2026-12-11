package model

// cspell:ignore omitzero

import (
	"cmp"
	"time"

	"go.gh.ink/json"
)

// MaxMailHTMLBytes 限制每种语言的 HTML 正文，包括内嵌图片的 Base64 文本
const MaxMailHTMLBytes = 2 << 20

// MailTemplate 包含翻译后的验证电子邮件主题和正文
type MailTemplate struct {
	// Subject 包含翻译后的电子邮件主题模板
	Subject string `json:"subject"`
	// Body 包含翻译后的电子邮件正文模板
	Body string `json:"body"`
	// HTML 保存可选的富文本邮件模板
	HTML string `json:"html,omitempty"`
}

// SMSTemplate 包含已批准的提供方模板及其参数映射
type SMSTemplate struct {
	// ID 标识已批准的短信提供方模板
	ID string `json:"template_id"`
	// SignName 包含已批准的短信发送方签名
	SignName string `json:"sign_name"`
	// Parameters 将短信提供方的参数映射到模板值
	Parameters map[string]string `json:"parameters"`
	// ParameterOrder 指定位置短信提供程序的参数序列
	ParameterOrder []string `json:"parameter_order"`
}

// MessagePriority 保存邮件和短信发送方的优先顺序，第一项优先
type MessagePriority struct {
	// Email 按优先级排列邮件连接器
	Email []string `json:"email"`
	// SMS 按优先级排列短信连接器
	SMS []string `json:"sms"`
}

// Channel 返回指定渠道的发送顺序
func (p MessagePriority) Channel(channel string) []string {
	switch channel {
	case "email":
		return p.Email
	case "sms":
		return p.SMS
	default:
		return nil
	}
}

// MessageRoutes 为投递目的分配已启用的连接器
type MessageRoutes struct {
	// Email 将投递目的映射到电子邮件连接器标识符
	Email map[string]string `json:"email"`
	// SMS 将投递目的映射到短信连接器标识符
	SMS map[string]string `json:"sms"`
}

// MarshalJSON 将未分配通道编码为空对象，这是客户端声明的形式
func (routes MessageRoutes) MarshalJSON() ([]byte, error) {
	// plain 保留字段和 JSON 标签，调用编码器时不会再次进入 MarshalJSON
	type plain MessageRoutes
	encoded := plain(routes)

	// 在副本上把未分配的通道补成空对象，调用方仍保留原来的 nil 值
	if encoded.Email == nil {
		encoded.Email = map[string]string{}
	}

	if encoded.SMS == nil {
		encoded.SMS = map[string]string{}
	}

	return json.Marshal(encoded)
}

// ApplicationMessaging 包含应用投递和翻译后的模板覆盖内容
type ApplicationMessaging struct {
	// Routes 为电子邮件和短信连接器分配应用投递目的
	Routes MessageRoutes `json:"routes"`
	// CodeMailTemplates 将本地化设置映射到验证码电子邮件模板
	CodeMailTemplates map[string]MailTemplate `json:"code_mail_templates"`
	// SMSTemplates 将语言和投递目的映射到批准的短信模板
	SMSTemplates map[string]map[string]SMSTemplate `json:"sms_templates"`
}

// Connector 按用途选择连接器，安全通知和邀请始终使用实例路由
func (routes MessageRoutes) Connector(application MessageRoutes, channel, purpose string) string {
	var instance, app map[string]string
	switch channel {
	case "email":
		instance, app = routes.Email, application.Email
	case "sms":
		instance, app = routes.SMS, application.SMS
	default:
		return ""
	}
	if purpose == "security" || purpose == "invite" {
		return cmp.Or(instance[purpose], instance["default"])
	}
	return cmp.Or(app[purpose], app["default"], instance[purpose], instance["default"])
}

// DeliveryEvent 是投递给订阅方的公开事件，只携带业务标识和发生时间
type DeliveryEvent struct {
	// ID 对应公开的审计事件标识
	ID string `json:"id,omitempty"`
	// Type 记录订阅方匹配的事件名称
	Type string `json:"type"`
	// CreatedAt 记录事件发生的时间
	CreatedAt time.Time `json:"created_at"`
	// Data 只包含操作者、目标、应用和结果等公开字段
	Data map[string]string `json:"data"`
}

// SecurityNotice 保存入队时的收件人、路由和本地化设置，重试时使用同一份快照
type SecurityNotice struct {
	DeliveryEvent
	// ConnectorID 固定本次通知使用的连接器
	ConnectorID string `json:"connector_id"`
	// Email 保存邮件入队时的收件地址
	Email string `json:"email,omitempty"`
	// Phone 保存短信入队时的收件号码
	Phone string `json:"phone,omitempty"`
	// Locale 确定通知使用的语言
	Locale string `json:"locale"`
	// Brand 保存入队时的品牌名称
	Brand string `json:"brand"`
	// Zoneinfo 保存收件账号的时区
	Zoneinfo string `json:"zoneinfo"`
	// Template 保存短信模板和参数顺序
	Template SMSTemplate `json:"template,omitzero"`
}
