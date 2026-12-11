package notify

import (
	stdjson "encoding/json"
	"io"
	"mime"
	"net/http"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"go.gh.ink/json"
)

// logtoSMSTypes 将投递用途映射到 Logto 约定的模板名称
var logtoSMSTypes = map[string]string{"login": "SignIn", "register": "Register", "reset": "ForgotPassword", "contact": "Generic"}

// webhookSMSBody 按选定协议生成请求，未指定格式时保留原来的 Webhook 报文
func webhookSMSBody(format string, message SMS) ([]byte, error) {
	if format != "logto" {
		message.Payload = nil
		return json.Marshal(message)
	}
	typ := logtoSMSTypes[message.Purpose]
	if typ == "" {
		return nil, apperrors.ErrSMSNotRetryable
	}

	// 已排队的旧任务仅保存了模板参数
	payload := message.Payload
	if payload == nil && message.TemplateParameters["code"] != "" {
		payload = &SMSCodePayload{Code: message.TemplateParameters["code"]}
	}
	if payload == nil || payload.Code == "" {
		return nil, apperrors.ErrSMSMessageInvalid
	}
	return json.Marshal(struct {
		To      string          `json:"to"`
		Type    string          `json:"type"`
		Payload *SMSCodePayload `json:"payload"`
		IP      string          `json:"ip,omitempty"`
	}{message.To, typ, payload, message.IP})
}

// webhookSMSResult 检查 HTTP 状态和 OpenAPI 网关的业务结果，不记录响应正文
func webhookSMSResult(resp *http.Response, format string) (int, error) {
	status := resp.StatusCode
	if status < 200 || status >= 300 {
		return status, apperrors.ErrSMSRejected
	}
	if format != "logto" || status == http.StatusNoContent {
		return status, nil
	}
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if mediaType != "application/json" {
		return status, nil
	}
	const limit = 32 * 1024
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(raw) > limit {
		return status, apperrors.ErrSMSRejected
	}
	if len(raw) == 0 {
		return status, nil
	}

	// 仅识别网关约定的响应结构，普通 HTTP 短信服务仍可直接返回 2xx
	var result struct {
		Code    *int               `json:"code"`
		Message *string            `json:"msg"`
		Data    stdjson.RawMessage `json:"data"`
	}
	if json.Unmarshal(raw, &result) == nil && result.Code != nil && result.Message != nil && len(result.Data) > 0 {
		return status, gatewayResponseFailure(*result.Code)
	}
	return status, nil
}

// gatewayResponseFailure 将权限、套餐或参数错误直接标为失败，上游服务暂时不可用时允许重试
func gatewayResponseFailure(code int) error {
	switch {
	case code < 400:
		return nil
	case code >= 400 && code < 500 && code != http.StatusRequestTimeout && code != http.StatusTooManyRequests,
		code == 1001, code == 1002, code == 1003, code == 2001:
		return apperrors.WithCause(apperrors.ErrSMSNotRetryable, apperrors.ErrSMSRejected)
	default:
		return apperrors.ErrSMSRejected
	}
}
