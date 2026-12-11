package connector

import (
	"encoding/base64"
	"net"
	"net/mail"
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/deliveryhttp"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"go.gh.ink/json"
	"go.gh.ink/regexp"
	"golang.org/x/net/http/httpguts"
)

// validateGeeTest 验证提供方配置的质询标识符和密钥长度
func validateGeeTest(values map[string]any, secrets map[string]string) error {
	if !regexp.MustCompile(`^[a-fA-F0-9]{32}$`).MatchString(String(values, "captcha_id")) ||
		len(secrets["captcha_key"]) < 16 || len(secrets["captcha_key"]) > 256 {
		return apperrors.ErrConnectorInvalid
	}
	return nil
}

// validateWebhookEndpoint 核对投递地址和已填写的凭据，必填项由各驱动的字段定义校验
func validateWebhookEndpoint(values map[string]any, secrets map[string]string) error {
	key, header := secrets["signing_secret"], secrets["authentication_header"]
	if !ValidURL(String(values, "endpoint")) || key != "" && (len(key) < 16 || len(key) > 4096) {
		return apperrors.ErrConnectorInvalid
	}
	if header != "" && (!httpguts.ValidHeaderFieldValue(header) || strings.TrimSpace(header) != header) {
		return apperrors.ErrConnectorInvalid
	}
	return nil
}

// validateAlipay 检查应用标识符和生产回调来源
func validateAlipay(values map[string]any) error {
	if !identifier.MatchString(String(values, "app_id")) || !strings.HasPrefix(config.Get().URLs.API, "https://") {
		return apperrors.ErrConnectorInvalid
	}
	return nil
}

// validateSMTP 验证邮件服务器目的地和发送方地址
func validateSMTP(values map[string]any) error {
	host := String(values, "host")
	if ip := net.ParseIP(host); ip != nil && !deliveryhttp.Permitted(ip) {
		return apperrors.WithResourceID(apperrors.WithCause(apperrors.ErrConnectorInvalid, apperrors.ErrDeliveryAddress), "host")
	}
	if strings.ContainsAny(host, " /:@\\\t") || len(host) > 253 {
		return apperrors.ErrConnectorInvalid
	}
	if _, err := mail.ParseAddress(String(values, "from")); err != nil {
		return apperrors.ErrConnectorInvalid
	}
	if name := String(values, "client_name"); name != "" && !hostName.MatchString(name) {
		return apperrors.WithResourceID(apperrors.ErrConnectorInvalid, "client_name")
	}
	return nil
}

// hostName 匹配一个完全限定的或单标签的 DNS 主机名
var hostName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?){0,8}$`)

// validateGlobalTemplates 检查可选的国际短信模板标识符及其内容
func validateGlobalTemplates(raw string) error {
	if raw == "" {
		return nil
	}
	var templates map[string]string
	if json.Unmarshal([]byte(raw), &templates) != nil || templates == nil || len(templates) > 100 {
		return apperrors.ErrConnectorInvalid
	}
	for id, body := range templates {
		if !identifier.MatchString(id) || body == "" || len(body) > 4096 {
			return apperrors.ErrConnectorInvalid
		}
	}
	return nil
}

// validateQCloudSMS 验证腾讯账号标识符和可选地区
func validateQCloudSMS(values map[string]any) error {
	if !regexp.MustCompile(`^[0-9]{1,32}$`).MatchString(String(values, "sms_app_id")) {
		return apperrors.ErrConnectorInvalid
	}
	if value := String(values, "region"); value != "" && !region.MatchString(value) {
		return apperrors.ErrConnectorInvalid
	}
	return nil
}

// validateUCloudSMS 检查配置好的项目标识符
func validateUCloudSMS(values map[string]any) error {
	if !identifier.MatchString(String(values, "project_id")) {
		return apperrors.ErrConnectorInvalid
	}
	return nil
}

// validateVolcSMS 验证配置好的短信账号标识符
func validateVolcSMS(values map[string]any) error {
	if !identifier.MatchString(String(values, "sms_account")) {
		return apperrors.ErrConnectorInvalid
	}
	return nil
}

// validateWeChat 验证组件标识符、回调加密密钥以及实例来源
func validateWeChat(values map[string]any, secrets map[string]string) error {
	key, err := base64.RawStdEncoding.DecodeString(secrets["encoding_aes_key"])
	if !identifier.MatchString(String(values, "component_app_id")) || err != nil || len(key) != 32 ||
		len(secrets["encoding_aes_key"]) != 43 || len(secrets["callback_token"]) > 128 {
		return apperrors.ErrConnectorInvalid
	}
	if !strings.HasPrefix(config.Get().URLs.API, "https://") {
		return apperrors.ErrConnectorInvalid
	}
	return nil
}
