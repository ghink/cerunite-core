package admin

import (
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n/content"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// validateDeliverySettings 标识无效的翻译、模板和投递前提条件
func validateDeliverySettings(tx *xorm.Session, settings *policy.Settings) error {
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

	return validatePrioritySettings(tx, settings)
}

// validateDeliveryPrerequisites 在不需要恢复或通知的情况下识别策略切换
func validateDeliveryPrerequisites(settings *policy.Settings, routes repository.MessageRouteBindings) error {
	if !settings.SecurityNotificationsSMS && !settings.SecurityNotifications && settings.PasswordMaxAgeDays <= 0 {
		return nil
	}

	// 每个启用的投递策略都需要有可用的路由
	if settings.SecurityNotificationsSMS && routes.Connector("sms", "security") == "" {
		return apperrors.WithField(apperrors.ErrSecuritySMSConnectorRequired, "security_notifications_sms")
	}

	if settings.SecurityNotifications && routes.Connector("email", "security") == "" {
		return apperrors.WithField(apperrors.ErrSecurityEmailConnectorRequired, "security_notifications")
	}

	// 密码设有有效期时，邮件和短信中至少要有一个可用的重置通道
	if settings.PasswordMaxAgeDays > 0 && routes.Connector("email", "reset") == "" && routes.Connector("sms", "reset") == "" {
		return apperrors.WithField(apperrors.ErrPasswordRecoveryChannelRequired, "password_max_age_days")
	}

	return nil
}

// validatePrioritySettings 检查发送顺序中的标识、重复项和渠道，并验证必要的投递方式
func validatePrioritySettings(tx *xorm.Session, settings *policy.Settings) error {
	routes := repository.MessageRouteBindings{Instance: settings.MessageRoutes, Priority: settings.MessagePriority}
	email, err := validatePriorityChannel(tx, "email", settings.MessagePriority.Email)
	if err != nil {
		return err
	}
	sms, err := validatePriorityChannel(tx, "sms", settings.MessagePriority.SMS)
	if err != nil {
		return err
	}
	routes.Senders.Email, routes.Senders.SMS = email, sms
	return validateDeliveryPrerequisites(settings, routes)
}

// validatePriorityChannel 核对候选列表中的标识和渠道，返回仍能承接投递的发送方
func validatePriorityChannel(tx *xorm.Session, channel string, order []string) ([]string, error) {
	field := data.StrConcat("message_priority.", channel)
	if order == nil {
		return nil, apperrors.WithField(apperrors.ErrFieldType, field)
	}
	if len(order) == 0 {
		return nil, nil
	}
	if len(order) > maximumConnectorSelection {
		return nil, apperrors.WithFieldRange(apperrors.ErrFieldCollectionSize, field, 0, maximumConnectorSelection)
	}

	// 相同连接器不能占据两个顺位，错误定位到当前渠道的列表
	seen := map[string]bool{}
	for _, id := range order {
		if !security.ValidResourceID(id) || seen[id] {
			return nil, apperrors.WithField(apperrors.ErrFieldChoice, field)
		}
		seen[id] = true
	}

	// 实例设置锁与连接器写入互斥，已停用的发送方可以保留原顺位
	var records []struct {
		ID      string `xorm:"'id'"`
		Enabled bool
	}
	if err := tx.Table("connectors").Cols("id", "enabled").Where("capability=?", channel).In("id", order).Find(&records); err != nil {
		return nil, apperrors.WithContext(err, "settings.priority.read")
	}
	if len(records) != len(order) {
		return nil, apperrors.WithField(apperrors.ErrFieldSenderUnavailable, field)
	}
	var enabled []string
	for _, record := range records {
		if record.Enabled {
			enabled = append(enabled, record.ID)
		}
	}
	return enabled, nil
}
