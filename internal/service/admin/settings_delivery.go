package admin

import (
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n/content"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
)

// validateDeliverySettings 标识无效的翻译、模板和投递前提条件
func validateDeliverySettings(settings *policy.Settings) error {
	if settings.DefaultLocale == "" || content.Tag(settings.DefaultLocale) != settings.DefaultLocale {
		return apperrors.WithField(apperrors.ErrFieldChoice, "default_locale")
	}

	if settings.CodeMailTemplates[settings.DefaultLocale].Subject == "" {
		return apperrors.WithField(apperrors.ErrDefaultMailTemplateRequired, "code_mail_templates")
	}

	if err := fieldTranslations("brand_name_i18n", settings.BrandNameI18n, 80); err != nil {
		return err
	}

	if err := fieldTranslations("brand_tagline_i18n", settings.BrandTaglineI18n, 160); err != nil {
		return err
	}

	if err := validateMailTemplates(settings.CodeMailTemplates, "code_mail_templates"); err != nil {
		return err
	}

	if err := policy.ValidateSMSTemplates(settings.SMSTemplates, "sms_templates"); err != nil {
		return err
	}

	return validateDeliveryPrerequisites(settings)
}

// validateDeliveryPrerequisites 在不需要恢复或通知的情况下识别策略切换
func validateDeliveryPrerequisites(settings *policy.Settings) error {
	if !settings.SecurityNotificationsSMS && !settings.SecurityNotifications && settings.PasswordMaxAgeDays <= 0 {
		return nil
	}
	routes := settings.MessageRoutes
	var application model.MessageRoutes

	// 每个启用的投递策略都需要有可用的路由
	if settings.SecurityNotificationsSMS && routes.Connector(application, "sms", "security") == "" {
		return apperrors.WithField(apperrors.ErrSecuritySMSConnectorRequired, "security_notifications_sms")
	}

	if settings.SecurityNotifications && routes.Connector(application, "email", "security") == "" {
		return apperrors.WithField(apperrors.ErrSecurityEmailConnectorRequired, "security_notifications")
	}

	// 密码设有有效期时，邮件和短信中至少要有一个可用的重置通道
	if settings.PasswordMaxAgeDays > 0 && routes.Connector(application, "email", "reset") == "" && routes.Connector(application, "sms", "reset") == "" {
		return apperrors.WithField(apperrors.ErrPasswordRecoveryChannelRequired, "password_max_age_days")
	}

	return nil
}
