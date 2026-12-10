package repository

import (
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"xorm.io/xorm"
)

// MessageRouteSources 同时读取实例路由与已启用静态应用的路由，供投递和能力查询共用
const MessageRouteSources = `SELECT (SELECT value->'message_routes' FROM instance_settings WHERE key='identity') AS instance,
	(SELECT messaging->'routes' FROM oidc_clients WHERE id=? AND NOT disabled AND NOT dynamic) AS application`

// MessageRouteBindings 保存同一快照中的两组原始路由
type MessageRouteBindings struct {
	// Instance 保存实例为各渠道配置的路由
	Instance model.MessageRoutes `xorm:"jsonb 'instance'"`
	// Application 保存已启用的静态应用为各渠道配置的路由
	Application model.MessageRoutes `xorm:"jsonb 'application'"`
}

// ReadMessageRoutes 读取当前会话可见的实例与应用投递设置
func ReadMessageRoutes(tx *xorm.Session, applicationID string) (MessageRouteBindings, error) {
	var routes MessageRouteBindings
	_, err := tx.SQL(MessageRouteSources, applicationID).Get(&routes)
	return routes, err
}
