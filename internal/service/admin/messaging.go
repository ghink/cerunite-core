package admin

import (
	"maps"
	"slices"
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// validateMessageRoutes 验证对启用的发送方有有限制的目的分配
func validateMessageRoutes(tx *xorm.Session, routes model.MessageRoutes, field string) error {
	for _, channel := range []struct {
		name     string
		bindings map[string]string
	}{{"email", routes.Email}, {"sms", routes.SMS}} {
		if len(channel.bindings) > 7 {
			return apperrors.WithFieldRange(apperrors.ErrFieldCollectionSize, strings.Join([]string{field, channel.name}, "."), 0, 7)
		}

		for _, purpose := range slices.Sorted(maps.Keys(channel.bindings)) {
			id := channel.bindings[purpose]
			if purpose != "default" && purpose != "register" && purpose != "login" && purpose != "reset" && purpose != "contact" &&
				purpose != "security" && !(channel.name == "email" && purpose == "invite") {
				return apperrors.WithField(apperrors.ErrFieldChoice, strings.Join([]string{field, channel.name}, "."))
			}
			if id == "" {
				continue
			}
			if !security.ValidResourceID(id) {
				return apperrors.WithField(apperrors.ErrFieldChoice, strings.Join([]string{field, channel.name, purpose}, "."))
			}

			var sender connector.Record

			// 在事务中锁定所选连接器并检查通道能力，避免保存已经失效的投递路由
			found, err := tx.SQL("SELECT * FROM connectors WHERE id=? FOR SHARE", id).Get(&sender)
			if err != nil {
				return apperrors.WithContext(apperrors.WithCause(apperrors.ErrServiceUnavailable, err), "settings.sender")
			}
			if !found || sender.Capability != channel.name || !sender.Enabled {
				cause := apperrors.WithCause(apperrors.ErrFieldSenderUnavailable, apperrors.ErrMessageRoutesInvalid)
				return apperrors.WithField(cause, strings.Join([]string{field, channel.name, purpose}, "."))
			}
		}
	}

	return nil
}

// applyApplicationMessaging 验证并替换应用消息自定义设置
func applyApplicationMessaging(tx *xorm.Session, req *ApplicationInput, client *model.Client) error {
	if req.Messaging == nil {
		return nil
	}

	value := *req.Messaging
	for _, channel := range []struct {
		name     string
		bindings map[string]string
	}{{"email", value.Routes.Email}, {"sms", value.Routes.SMS}} {
		for _, purpose := range slices.Sorted(maps.Keys(channel.bindings)) {
			if purpose == "security" || purpose == "invite" {
				return apperrors.WithField(apperrors.ErrFieldChoice, data.StrConcat("messaging.routes.", channel.name, ".", purpose))
			}
		}
	}

	// 先校验应用覆盖的投递路由，再校验邮件和短信模板
	if err := validateMessageRoutes(tx, value.Routes, "messaging.routes"); err != nil {
		return err
	}

	if len(value.CodeMailTemplates) > 0 {
		if err := validateMailTemplates(value.CodeMailTemplates, "messaging.code_mail_templates"); err != nil {
			return err
		}
	}
	if len(value.SMSTemplates) > 0 {
		if err := policy.ValidateSMSTemplates(value.SMSTemplates, "messaging.sms_templates"); err != nil {
			return err
		}
	}

	client.Messaging = value
	return nil
}
