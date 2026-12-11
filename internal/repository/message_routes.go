package repository

import (
	"slices"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"xorm.io/xorm"
)

// MessageRouteSources 在同一快照中读取实例路由、应用覆盖和已启用的发送方
const MessageRouteSources = `SELECT s.value->'message_routes' AS instance, s.value->'message_priority' AS priority,
 (SELECT messaging->'routes' FROM oidc_clients WHERE id=? AND NOT disabled AND NOT dynamic) AS application,
 (SELECT jsonb_object_agg(capability, ids) FROM (
   SELECT capability, jsonb_agg(id ORDER BY created_at,id) AS ids FROM connectors
   WHERE enabled AND capability IN ('email','sms') GROUP BY capability
 ) channels) AS senders
 FROM (VALUES ('identity')) AS k(key) LEFT JOIN instance_settings s ON s.key=k.key`

// MessageRouteBindings 保存选择发送方需要的路由和可用渠道
type MessageRouteBindings struct {
	// Instance 保存实例为各渠道配置的路由
	Instance model.MessageRoutes `xorm:"jsonb 'instance'"`
	// Application 保存已启用的静态应用为各渠道配置的路由
	Application model.MessageRoutes `xorm:"jsonb 'application'"`
	// Priority 保存管理员指定的渠道发送顺序
	Priority model.MessagePriority `xorm:"jsonb 'priority'"`
	// Senders 按创建顺序列出各渠道已启用的连接器
	Senders model.MessagePriority `xorm:"jsonb 'senders'"`
}

// Connector 先使用显式路由，再按该渠道的优先顺序选择已启用的发送方
func (routes MessageRouteBindings) Connector(channel, purpose string) string {
	if id := routes.Instance.Connector(routes.Application, channel, purpose); id != "" {
		return id
	}
	// 明确指定的候选列表只在已启用的发送方中依次匹配
	order := routes.Priority.Channel(channel)
	enabled := routes.Senders.Channel(channel)
	for _, id := range order {
		if slices.Contains(enabled, id) {
			return id
		}
	}

	// 尚未设置顺序时，登录与联系方式验证使用最早创建且仍启用的发送方
	if (purpose == "login" || purpose == "contact") && len(order) == 0 && len(enabled) > 0 {
		return enabled[0]
	}
	return ""
}

// Resolved 生成投递验证码、登录链接和通知实际使用的路由
func (routes MessageRouteBindings) Resolved() model.MessageRoutes {
	resolved := model.MessageRoutes{Email: map[string]string{}, SMS: map[string]string{}}
	for _, purpose := range [...]string{"default", "register", "login", "reset", "contact", "security", "invite"} {
		resolved.Email[purpose] = routes.Connector("email", purpose)
		resolved.SMS[purpose] = routes.Connector("sms", purpose)
	}
	return resolved
}

// ReadMessageRoutes 读取当前会话可见的实例与应用投递设置
func ReadMessageRoutes(tx *xorm.Session, applicationID string) (MessageRouteBindings, error) {
	var routes MessageRouteBindings
	_, err := tx.SQL(MessageRouteSources, applicationID).Get(&routes)
	return routes, err
}
