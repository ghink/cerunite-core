package handler

import (
	"errors"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// nativeErrorKey 将已知的原生故障映射到稳定的恢复密钥，同时不暴露诊断文本
func nativeErrorKey(err error) string {
	mappings := []struct {
		fault *apperrors.Fault
		key   string
	}{
		{apperrors.ErrNativeLoginExpired, "native_login_expired"},
		{apperrors.ErrNativePlatformLoginRejected, "native_platform_login_rejected"},
		{apperrors.ErrNativeInteractionChanged, "native_interaction_changed"},
		{apperrors.ErrRequestInvalid, "request_invalid"},
		{apperrors.ErrAccessForbidden, "access_forbidden"},
		{apperrors.ErrRequestRateLimited, "rate_limited"},
		{apperrors.ErrPlatformUnavailable, "platform_unavailable"},
		{apperrors.ErrServiceUnavailable, "service_unavailable"},
		{apperrors.ErrDatabaseUnavailable, "service_unavailable"},

		{apperrors.ErrContactIdentifierInvalid, "contact_identifier_invalid"},
		{apperrors.ErrAuthenticationVerification, "authentication_verification"},
		{apperrors.ErrVerificationDeliveryLimited, "verification_delivery_limited"},
		{apperrors.ErrAccountSecuritySetupRequired, "account_security_setup_required"},
		{apperrors.ErrApplicationRegistrationUnavailable, "application_registration_unavailable"},
		{apperrors.ErrAssociationAccountChanged, "association_account_changed"},
		{apperrors.ErrAssociationAccountExists, "association_account_exists"},
		{apperrors.ErrContactRegistrationUnavailable, "contact_registration_unavailable"},
		{apperrors.ErrPlatformIdentityLinked, "platform_identity_linked"},
	}

	// 按顺序匹配错误链中的业务错误，包装过的错误也能映射到客户端认识的键
	for _, item := range mappings {
		if errors.Is(err, item.fault) {
			return item.key
		}
	}

	return ""
}
