package identity

import (
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// platformField 在保留平台输入类别的同时，识别无效的凭据
func platformField(fault *apperrors.Fault, field string) error {
	return apperrors.WithField(apperrors.WithCause(fault, apperrors.ErrPlatformInput), field)
}

// validateDirectCredentials 在加密之前，验证每个平台的凭据
func validateDirectCredentials(c *Connection, v DirectCredentials) error {
	switch c.Platform {
	case "wechat":
		return validateWechatCredentials(c.AppID, v)
	case "alipay":
		if len(c.AppID) != 16 || strings.Trim(c.AppID, "0123456789") != "" {
			return platformField(apperrors.ErrFieldText, "app_id")
		}
		if v.AppSecret != "" {
			return platformField(apperrors.ErrFieldIncompatible, "app_secret")
		}
		_, err := NewAlipayPlatform(c.AppID, []byte(v.PrivateKey), []byte(v.PublicKey))
		return err
	default:
		return platformField(apperrors.ErrFieldChoice, "platform")
	}
}

// validateWechatCredentials 标识格式错误或不兼容的微信凭据
func validateWechatCredentials(appID string, v DirectCredentials) error {
	if len(appID) != 18 || !strings.HasPrefix(appID, "wx") {
		return platformField(apperrors.ErrFieldText, "app_id")
	}

	if len(v.AppSecret) != 32 {
		return apperrors.WithFieldByteRange(apperrors.WithCause(apperrors.ErrFieldTextLength, apperrors.ErrPlatformInput), "app_secret", 32, 32)
	}

	if _, err := hexSecret(v.AppSecret); err != nil {
		return platformField(apperrors.ErrFieldText, "app_secret")
	}

	if v.PrivateKey != "" {
		return platformField(apperrors.ErrFieldIncompatible, "private_key")
	}

	if v.PublicKey != "" {
		return platformField(apperrors.ErrFieldIncompatible, "public_key")
	}

	return nil
}
