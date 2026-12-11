package policy

import (
	"context"
	"maps"
	"slices"
	"sync"

	"git.ghink.net/ghink/cerunite-core/internal/model"
)

// requestSnapshotKey 标识一个由某个传入请求读取的共享策略
type requestSnapshotKey struct{}

// requestSnapshot 异步加载固定的设置视图
type requestSnapshot struct {
	once     sync.Once
	settings Settings
	err      error
}

// WithRequestSnapshot 在请求中共享跨非事务性工作的设置
func WithRequestSnapshot(ctx context.Context) context.Context {
	if _, exists := ctx.Value(requestSnapshotKey{}).(*requestSnapshot); exists {
		return ctx
	}
	return context.WithValue(ctx, requestSnapshotKey{}, new(requestSnapshot))
}

// cloneSettings 保持调用者的可修改策略集合与请求快照相互独立
func cloneSettings(settings Settings) Settings {
	settings.MessagePriority.Email = slices.Clone(settings.MessagePriority.Email)
	settings.MessagePriority.SMS = slices.Clone(settings.MessagePriority.SMS)
	settings.MessageRoutes.Email = maps.Clone(settings.MessageRoutes.Email)
	settings.MessageRoutes.SMS = maps.Clone(settings.MessageRoutes.SMS)
	settings.BlockWords = slices.Clone(settings.BlockWords)
	settings.AllowedEmailDomains = slices.Clone(settings.AllowedEmailDomains)
	settings.BlockedEmailDomains = slices.Clone(settings.BlockedEmailDomains)
	settings.BrandNameI18n = maps.Clone(settings.BrandNameI18n)
	settings.BrandTaglineI18n = maps.Clone(settings.BrandTaglineI18n)
	settings.CodeMailTemplates = maps.Clone(settings.CodeMailTemplates)
	settings.SMSTemplates = cloneSMSTemplates(settings.SMSTemplates)
	return settings
}

// cloneSMSTemplates 复制 SMS 设置中的嵌套映射和位置参数
func cloneSMSTemplates(templates map[string]map[string]model.SMSTemplate) map[string]map[string]model.SMSTemplate {
	copy := maps.Clone(templates)
	for locale, purposes := range templates {
		values := maps.Clone(purposes)
		for purpose, template := range purposes {
			template.Parameters = maps.Clone(template.Parameters)
			template.ParameterOrder = slices.Clone(template.ParameterOrder)
			values[purpose] = template
		}
		copy[locale] = values
	}
	return copy
}
