package events

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/deliveryhttp"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"git.ghink.net/ghink/cerunite-core/internal/service/notify"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"go.gh.ink/json"
	"go.gh.ink/toolbox/data"
)

// send 在尝试限制内向发送者发送其类型的排队通知
func send(ctx context.Context, j *job) (int, error) {
	if j.Attempts > attemptLimit {
		return 0, apperrors.ErrDeliveryAttemptLimit
	}

	switch j.Kind {
	case "sms":
		return sendSMSJob(ctx, j)
	case "security_sms":
		return sendSecuritySMSJob(ctx, j)
	case "email":
		return sendMailJob(ctx, j)
	case "security":
		return sendSecurityMailJob(ctx, j)
	case "webhook":
		return sendWebhookJob(ctx, j)
	}
	return 0, apperrors.ErrDeliveryKindUnsupported
}

// sendSMSJob 解码并传递一个排队中的短信消息
func sendSMSJob(ctx context.Context, j *job) (int, error) {
	var sealed struct {
		Sealed string `json:"sealed"`
	}
	if json.Unmarshal([]byte(j.Payload), &sealed) != nil {
		return 0, apperrors.ErrSMSJobInvalid
	}
	raw, err := security.Open(sealed.Sealed)
	if err != nil {
		return 0, apperrors.WithCause(apperrors.ErrSMSJobInvalid, err)
	}

	var queued struct {
		notify.SMS
		ConnectorID string `json:"connector_id"`
	}

	// 先核对解密出的投递记录确实属于当前任务，再调用短信连接器
	if json.Unmarshal([]byte(raw), &queued) != nil || queued.ID != j.EventID || queued.ConnectorID == "" {
		return 0, apperrors.ErrSMSNotRetryable
	}
	message := queued.SMS
	message.ConnectorID = queued.ConnectorID
	message.Attempt = j.Attempts
	return notify.SendSMS(ctx, message)
}

// sendSecuritySMSJob 解码并传递排队中的安全短信
func sendSecuritySMSJob(ctx context.Context, j *job) (int, error) {
	var notice model.SecurityNotice
	if json.Unmarshal([]byte(j.Payload), &notice) != nil || notice.Phone == "" || notice.Locale == "" || notice.ConnectorID == "" {
		return 0, apperrors.ErrSMSNotRetryable
	}

	p := policy.Defaults()
	p.BrandName = notice.Brand
	p.SMSTemplates[notice.Locale] = map[string]model.SMSTemplate{"security": notice.Template}
	message, err := notify.SecuritySMS(
		p, notice.ConnectorID, notice.Locale, notice.Phone, notice.Type, notice.CreatedAt, notify.NoticeZone(notice.Zoneinfo),
	)
	if err != nil {
		return 0, err
	}
	message.ID = j.EventID
	message.Attempt = j.Attempts
	return notify.SendSMS(ctx, message)
}

// sendMailJob 解码并传递一个排队中的电子邮件消息
func sendMailJob(ctx context.Context, j *job) (int, error) {
	var v struct {
		Sealed string `json:"sealed"`
	}
	if json.Unmarshal([]byte(j.Payload), &v) != nil {
		return 0, apperrors.ErrMailJobInvalid
	}
	raw, e := security.Open(v.Sealed)
	if e != nil {
		return 0, apperrors.WithCause(apperrors.ErrMailJobInvalid, e)
	}

	var mail Mail
	if json.Unmarshal([]byte(raw), &mail) != nil || mail.ConnectorID == "" {
		return 0, apperrors.ErrMailJobInvalid
	}
	live, err := mail.deliverable(ctx)
	if err != nil || !live {
		j.cancelled = err == nil
		return 0, err
	}
	return 0, notify.SendEmailFor(ctx, mail.ConnectorID, mail.To, notify.Email{Subject: mail.Subject, Text: mail.Body, HTML: mail.HTML})
}

// sendSecurityMailJob 解码并传递排队中的安全消息
func sendSecurityMailJob(ctx context.Context, j *job) (int, error) {
	var notice model.SecurityNotice
	if json.Unmarshal([]byte(j.Payload), &notice) != nil || notice.Email == "" || notice.ConnectorID == "" {
		return 0, apperrors.ErrSecurityNoticeInvalid
	}
	if notice.Locale == "" {
		p, err := policy.Get(ctx)
		if err != nil {
			return 0, err
		}
		notice.Locale, notice.Brand = p.DefaultLocale, p.BrandName
	}

	subject, body := notify.SecurityMail(notice.Locale, notice.Brand, notice.Type, notice.CreatedAt, notify.NoticeZone(notice.Zoneinfo))
	return 0, notify.SendEmailFor(ctx, notice.ConnectorID, notice.Email, notify.Email{Subject: subject, Text: body, HTML: notify.SystemMailHTML(body, "")})
}

// webhookDestination 加载一个作业的启用了连接器，并为其提供地址和签名密钥
func webhookDestination(ctx context.Context, j *job) (string, string, error) {
	r, e := connector.Get(ctx, j.Endpoint)
	if errors.Is(e, apperrors.ErrConnectorNotFound) || e == nil && (!r.Enabled || r.Kind != "webhook") {
		return "", "", apperrors.ErrWebhookUnavailable
	}
	if e != nil {
		return "", "", e
	}

	address := connector.String(r.Configuration, "endpoint")
	if !connector.ValidURL(address) {
		return "", "", apperrors.ErrWebhookEndpointInvalid
	}
	secrets, e := r.Secrets()
	if e != nil {
		return "", "", e
	}
	if len(secrets["signing_secret"]) < 16 {
		return "", "", apperrors.ErrWebhookSigningSecretMissing
	}
	return address, secrets["signing_secret"], nil
}

// sendWebhookJob 签署并传递一个排队中的 Webhook 事件
func sendWebhookJob(ctx context.Context, j *job) (int, error) {
	address, secret, e := webhookDestination(ctx, j)
	if e != nil {
		return 0, e
	}
	req, e := http.NewRequestWithContext(ctx, "POST", address, bytes.NewBufferString(j.Payload))
	if e != nil {
		return 0, apperrors.WithCause(apperrors.ErrWebhookEndpointInvalid, e)
	}

	// 签署时间戳、事件标识符和确切的载荷
	timestamp := data.I64toa(time.Now().Unix())
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strings.Join([]string{timestamp, j.EventID, j.Payload}, ".")))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Cerunite-Webhooks/1")
	req.Header.Set("X-Cerunite-Event-ID", j.EventID)
	req.Header.Set("X-Cerunite-Timestamp", timestamp)
	req.Header.Set("X-Cerunite-Signature", data.StrConcat("sha256=", hex.EncodeToString(mac.Sum(nil))))

	resp, e := deliveryhttp.Client().Do(req)
	if e != nil {
		return 0, apperrors.WithContext(apperrors.WithCause(apperrors.ErrWebhookTransport, e), "webhook.send")
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return resp.StatusCode, apperrors.ErrWebhookRejected
	}
	return resp.StatusCode, nil
}
