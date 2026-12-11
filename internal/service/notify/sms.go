package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"maps"
	"net/http"
	"regexp"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/infra/deliveryhttp"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n/content"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"go.gh.ink/json"
	"go.gh.ink/toolbox/data"
)

// SMS 包含目标、提供方模板和有界投递元数据
type SMS struct {
	// ID 标识排队中的消息
	ID string `json:"id"`
	// To 保存接收方的电话号码
	To string `json:"to"`
	// Purpose 选择验证或安全模板
	Purpose string `json:"purpose"`
	// Locale 记录选定的消息语言
	Locale string `json:"locale"`
	// TemplateID 标识提供方模板
	TemplateID string `json:"template_id,omitempty"`
	// SignName 保留发送方提供方的签名
	SignName string `json:"sign_name,omitempty"`
	// TemplateParameters 将提供方参数映射到它们的消息值
	TemplateParameters map[string]string `json:"template_parameters"`
	// IP 记录原始请求地址
	IP string `json:"ip,omitempty"`
	// ParameterOrder 保留提供方参数顺序
	ParameterOrder []string `json:"parameter_order,omitempty"`
	// ConnectorID 连接选定的投递连接器
	ConnectorID string `json:"-"`
	// Attempt 记录当前的投递尝试
	Attempt int `json:"-"`
}

// NewSMS 对选定的连接器、已批准的模板以及提供方参数映射进行快照记录
func NewSMS(p policy.Settings, connectorID, locale, purpose, to string, payload map[string]string) (SMS, error) {
	locale = content.Select(p.SMSTemplates, locale, p.DefaultLocale)

	switch purpose {
	case "register", "login", "reset", "contact", "security":
	default:
		return SMS{}, apperrors.ErrSMSPurposeUnsupported
	}

	t := p.SMSTemplates[locale][purpose]
	canonical := map[string]string{"brand": p.BrandNameI18n.Pick(locale, p.BrandName)}

	maps.Copy(canonical, payload)

	// 将规范化的消息值映射到配置好的提供方参数中
	parameters := map[string]string{}

	if len(t.Parameters) == 0 {
		maps.Copy(parameters, canonical)
	} else {
		for k, source := range t.Parameters {
			parameters[k] = canonical[source]
		}
	}

	return SMS{
		ConnectorID:        connectorID,
		ParameterOrder:     append([]string(nil), t.ParameterOrder...),
		ID:                 security.Token(),
		To:                 to,
		Purpose:            purpose,
		Locale:             locale,
		TemplateID:         t.ID,
		SignName:           t.SignName,
		TemplateParameters: parameters,
	}, nil
}

// sms 根据所选模板生成验证短信
func sms(ctx context.Context, to, purpose, code, ip, clientID string) error {
	p := policy.Defaults()

	if database.ForContext(ctx) != nil {
		var err error
		p, err = policy.ForApplication(ctx, clientID)

		if err != nil {
			return err
		}
	}

	// 用选定策略生成短信的模板和参数，之后再交给具体发送驱动
	message, err := NewSMS(
		p, p.MessageRoutes.SMS[purpose], content.Preferred(ctx, p.DefaultLocale), purpose, to,
		map[string]string{"code": code, "minutes": "10"},
	)

	if err != nil {
		return err
	}

	message.IP = ip
	_, err = SendSMS(ctx, message)
	return err
}

// SecuritySMS 根据接收方所在地区的事件时间，从保存的模板中生成安全通知短信
func SecuritySMS(p policy.Settings, connectorID, locale, to, event string, at time.Time, zone *time.Location) (SMS, error) {
	return NewSMS(p, connectorID, locale, "security", to, map[string]string{
		"event": SecurityEventLabel(locale, event), "time": compactNoticeTime(at, zone),
		"message": i18n.Text(
			locale,
			"你的账号有一项安全变更。如果这不是你的操作，请自行打开平时使用的账号中心，检查设备并找回账号。",
			"Your account has a new security event. If you do not recognise it, open your usual account centre directly, review sessions and recover your account.",
		),
	})
}

// smsPhone 匹配国际电话号码的 E.164 格式
var smsPhone = regexp.MustCompile(`^\+[1-9][0-9]{6,14}$`)

// SendSMS 通过选定的短信连接器传递消息
func SendSMS(ctx context.Context, message SMS) (int, error) {
	if ctx == nil {
		return 0, apperrors.ErrSMSNotRetryable
	}

	if err := ctx.Err(); err != nil {
		return 0, apperrors.WithContext(apperrors.WithCause(apperrors.ErrSMSNotRetryable, err), "sms.send")
	}

	cfg, err := smsConnector(ctx, message)

	if err != nil {
		return 0, err
	}

	if cfg.Kind != "sms" {
		return sendCloudSMS(ctx, cfg, message, deliveryhttp.Client().Transport)
	}

	return sendWebhookSMS(ctx, cfg, message)
}

// smsConnector 加载消息的发送方，并仅将缺席或禁用的发送方标记为不可重试
func smsConnector(ctx context.Context, message SMS) (connector.SMSConfig, error) {
	id, err := message.ConnectorID, error(nil)

	if id == "" {
		id, err = connector.DeliveryID(ctx, "sms", message.Purpose, "")
	}

	var cfg connector.SMSConfig

	if err == nil {
		cfg, err = connector.SMSFor(ctx, id)
	}

	if errors.Is(err, apperrors.ErrConnectorNotConfigured) || errors.Is(err, apperrors.ErrConnectorNotFound) {
		return cfg, apperrors.WithContext(apperrors.WithCause(apperrors.ErrSMSNotRetryable, err), "sms.connector")
	}

	return cfg, apperrors.WithContext(err, "sms.connector")
}

// sendWebhookSMS 通过选定的 Webhook 连接器签名并传递一个有界消息
func sendWebhookSMS(ctx context.Context, cfg connector.SMSConfig, message SMS) (int, error) {
	if cfg.Endpoint == "" {
		return 0, apperrors.ErrSMSNotRetryable
	}

	if !smsPhone.MatchString(message.To) || len(message.ID) > 128 || message.ID == "" {
		return 0, apperrors.ErrSMSMessageInvalid
	}

	body, err := json.Marshal(message)

	if err != nil || len(body) > 32768 {
		return 0, apperrors.ErrSMSMessageInvalid
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.Endpoint, bytes.NewReader(body))

	if err != nil {
		return 0, apperrors.ErrSMSEndpointInvalid
	}

	// 事件标识始终随请求发出，认证和签名分别按连接器配置启用
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Cerunite-SMS/1")
	req.Header.Set("X-Cerunite-Event-ID", message.ID)
	if cfg.AuthenticationHeader != "" {
		req.Header.Set("Authorization", cfg.AuthenticationHeader)
	}
	if cfg.SigningSecret != "" {
		signWebhookSMS(req, body, cfg.SigningSecret)
	}
	resp, err := deliveryhttp.Client().Do(req)

	if err != nil {
		return 0, apperrors.WithContext(apperrors.WithCause(apperrors.ErrSMSTransport, err), "sms.send")
	}

	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return resp.StatusCode, apperrors.ErrSMSRejected
	}

	return resp.StatusCode, nil
}

// signWebhookSMS 为已启用签名的短信请求添加时间戳和原始正文的校验值
func signWebhookSMS(req *http.Request, body []byte, secret string) {
	timestamp := data.I64toa(time.Now().Unix())
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte{'.'})
	mac.Write(body)
	req.Header.Set("X-Cerunite-Timestamp", timestamp)
	req.Header.Set("X-Cerunite-Signature", data.StrConcat("sha256=", hex.EncodeToString(mac.Sum(nil))))
}
