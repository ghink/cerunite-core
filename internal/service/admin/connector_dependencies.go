package admin

import (
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"xorm.io/xorm"
)

// lockIdentityPolicy 在行锁定之前，通过策略验证来协调连接器更改
func lockIdentityPolicy(tx *xorm.Session) error {
	_, err := tx.Exec("SELECT pg_advisory_xact_lock(?)", database.IdentityPolicyLockKey)
	return apperrors.WithContext(apperrors.WithCause(apperrors.ErrServiceUnavailable, err), "settings.lock")
}

// requireUnusedConnector 拒绝禁用或删除被引用的服务
func requireUnusedConnector(tx *xorm.Session, record connector.Record) error {
	if record.Capability == "breach" {
		if err := requireUnusedBreachConnector(tx, record); err != nil {
			return err
		}
	}

	var reference struct {
		Source     string
		ResourceID string `xorm:"'resource_id'"`
		Field      string
	}

	// 查找实例设置和应用配置中对连接器的引用，命中时可指出具体资源和字段
	const query = `SELECT source,resource_id,field FROM (SELECT 'instance' AS source,s.key AS resource_id,
		'message_routes.'||channel.key||'.'||binding.key AS field
		FROM instance_settings s,jsonb_each(COALESCE(NULLIF(s.value->'message_routes','null'::jsonb),'{}')) channel,
		jsonb_each_text(COALESCE(NULLIF(channel.value,'null'::jsonb),'{}')) binding
		WHERE s.key='identity' AND binding.value=?
		UNION ALL SELECT 'application',c.id,'messaging.routes.'||channel.key||'.'||binding.key
		FROM oidc_clients c,jsonb_each(COALESCE(NULLIF(c.messaging->'routes','null'::jsonb),'{}')) channel,
		jsonb_each_text(COALESCE(NULLIF(channel.value,'null'::jsonb),'{}')) binding
		WHERE binding.value=?) dependencies ORDER BY source DESC,resource_id,field
		LIMIT 1`
	found, err := tx.SQL(query, record.ID, record.ID).Get(&reference)

	if err != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrServiceUnavailable, err), "connector.dependencies")
	}

	if found {
		return apperrors.WithResourceID(apperrors.WithConnectorDependency(apperrors.ErrMessageConnectorReferenced,
			reference.Source, reference.ResourceID, reference.Field), record.ID)
	}

	return nil
}

// requireUnusedBreachConnector 在启用违规检查时，保留有效的提供方
func requireUnusedBreachConnector(tx *xorm.Session, record connector.Record) error {
	var required bool
	const query = `SELECT EXISTS(SELECT 1 FROM instance_settings
		WHERE key='identity' AND value->>'breach_check'='true')
		AND NOT EXISTS(SELECT 1 FROM connectors WHERE capability='breach'
		AND enabled AND id<>?)`
	_, err := tx.SQL(query, record.ID).Get(&required)

	if err != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrServiceUnavailable, err), "connector.password_policy")
	}

	if required {
		return apperrors.WithResourceID(apperrors.WithConnectorDependency(apperrors.ErrConnectorPolicyReferenced,
			"instance", "identity", "breach_check"), record.ID)
	}

	return nil
}

// lockConnectorPolicy 允许独立连接器进行写操作，同时排除策略的替换
func lockConnectorPolicy(tx *xorm.Session) error {
	err := database.LockSharedIdentityPolicy(tx)
	return apperrors.WithContext(apperrors.WithCause(apperrors.ErrServiceUnavailable, err), "connector.policy_lock")
}
