package policy

import (
	"context"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"xorm.io/xorm"
)

// ForApplication 加载带有可信应用程序消息覆盖的实例设置
func ForApplication(ctx context.Context, clientID string) (Settings, error) {
	p, err := Get(ctx)
	if err != nil {
		return p, err
	}
	tx := database.ForContext(ctx).NewSession().Context(ctx)
	defer tx.Close()
	return applyApplicationSettings(tx, p, clientID)
}

// ForApplicationIn 读取调用者事务中的消息设置
func ForApplicationIn(ctx context.Context, tx *xorm.Session, clientID string) (Settings, error) {
	p, err := GetIn(ctx, tx)
	if err != nil {
		return p, err
	}
	return applyApplicationSettings(tx, p, clientID)
}

// applyApplicationSettings 解决已验证的应用程序和数据库投递路径
func applyApplicationSettings(tx *xorm.Session, p Settings, clientID string) (Settings, error) {
	if clientID == "" {
		p.MessageRoutes = p.MessageRoutes.ForApplication(model.MessageRoutes{})
		return p, nil
	}

	var client model.Client
	found, err := tx.ID(clientID).Get(&client)
	if err != nil {
		return p, err
	}
	if !found || client.Disabled {
		return p, apperrors.ErrApplicationUnavailable
	}
	if client.Dynamic {
		p.MessageRoutes = p.MessageRoutes.ForApplication(model.MessageRoutes{})
		return p, nil
	}
	p.MessageRoutes = p.MessageRoutes.ForApplication(client.Messaging.Routes)

	// 应用声明了独立品牌时覆盖实例展示信息，各项设置分别判断
	if client.Branding.DisplayName != "" {
		p.BrandName = client.Branding.DisplayName
		p.BrandNameI18n = client.Branding.DisplayNameI18n
	}
	if len(client.Branding.DisplayNameI18n) > 0 {
		p.BrandNameI18n = client.Branding.DisplayNameI18n
	}
	if len(client.Messaging.CodeMailTemplates) > 0 {
		p.CodeMailTemplates = client.Messaging.CodeMailTemplates
	}
	if len(client.Messaging.SMSTemplates) > 0 {
		p.SMSTemplates = client.Messaging.SMSTemplates
	}
	return p, nil
}
