// Package dynamic 获取、版本化并持久化经过验证的客户端元数据快照
package dynamic

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"go.gh.ink/json"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/protocol/cimd"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"go.gh.ink/toolbox/data"
	"xorm.io/builder"
)

// requestClientIDExpression 同时识别新旧授权请求中的应用标识，供撤销和清理共用
const requestClientIDExpression = "COALESCE(data::jsonb #>> '{auth,client_id}',data::jsonb #>> '{Auth,client_id}')"

// Snapshot 记录已验证的客户端元数据、缓存的新鲜度以及安全版本
type Snapshot struct {
	// ID 在管理操作中识别快照
	ID string
	// ClientID 保存用作客户端标识符的精确元数据 URL
	ClientID string
	// Version 标识与授权相关的安全状态
	Version int64
	// Revision 标识最后一次提交的元数据更新
	Revision int64
	// PolicyVersion 将快照绑定到实例元数据策略
	PolicyVersion int64
	// Blocked 记录管理员在动态客户端上的阻止状态
	Blocked bool
	// Invalid 标记需要重新验证的元数据
	Invalid bool
	// Fingerprint 标识与授权相关的元数据内容
	Fingerprint string
	// Metadata 包含已验证的客户端配置
	Metadata cimd.Metadata
	// FetchedAt 记录文档获取的时间
	FetchedAt time.Time
	// ExpiresAt 标记验证的元数据重用间隔的结束
	ExpiresAt time.Time
}

// Registry 获取并持久化带有版本的动态客户端元数据
type Registry struct {
	fetch       func(context.Context, string) (cimd.Document, error)
	allow       func(context.Context, string) (bool, error)
	mu          sync.Mutex
	resolutions map[string]*resolution
}

// NewRegistry 创建动态客户端元数据注册表
func NewRegistry() *Registry {
	f := cimd.NewFetcher()
	return &Registry{
		fetch: f.Fetch,
		allow: func(ctx context.Context, id string) (bool, error) {
			if allowed, err := cache.Allow(ctx, "cimd-fetch-global", "instance", 120, time.Minute); err != nil || !allowed {
				return allowed, err
			}
			return cache.Allow(ctx, "cimd-fetch-url", id, 1, 2*time.Second)
		},
	}
}

// read 加载带有可选行锁定的持久化元数据快照
func read(ctx context.Context, db database.RowQuerier, id string, lock bool) (*Snapshot, error) {
	query := `SELECT id,client_id,version,revision,policy_version,blocked,invalid,fingerprint,metadata::text,fetched_at,expires_at
		FROM oidc_client_metadata WHERE client_id=$1`
	if lock {
		query = data.StrConcat(query, " FOR UPDATE")
	}
	return scan(db.QueryRowContext(ctx, query, id))
}

// scan 解码持久化的动态应用快照
func scan(row *sql.Row) (*Snapshot, error) {
	var s Snapshot
	var raw string
	err := row.Scan(&s.ID, &s.ClientID, &s.Version, &s.Revision, &s.PolicyVersion, &s.Blocked, &s.Invalid, &s.Fingerprint, &raw, &s.FetchedAt, &s.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, metadataStorageFailure(err, "dynamic.snapshot.read")
	}
	if json.Unmarshal([]byte(raw), &s.Metadata) != nil || s.Metadata.ClientID != s.ClientID || s.Fingerprint != s.Metadata.Fingerprint() {
		return nil, apperrors.ErrDynamicClientUnavailable
	}
	return &s, nil
}

// Current 加载当前验证过的动态应用快照
func Current(ctx context.Context, id string) (*Snapshot, error) {
	db := database.ForContext(ctx).DB().DB
	const statement = `SELECT m.id,m.client_id,m.version,m.revision,m.policy_version,m.blocked,m.invalid,m.fingerprint,m.metadata::text,
		m.fetched_at,m.expires_at FROM oidc_client_metadata m
		JOIN oidc_metadata_policy p ON p.id=1 AND p.enabled
		AND p.version=m.policy_version JOIN oidc_clients c
		ON c.id=m.client_id AND c.dynamic AND NOT c.disabled
		WHERE m.client_id=$1`
	s, err := scan(db.QueryRowContext(ctx, statement, id))
	if err != nil {
		return nil, err
	}
	if s == nil || s.Blocked || s.Invalid {
		return nil, apperrors.ErrDynamicClientUnavailable
	}
	return s, nil
}

// Check 验证当前策略和应用程序快照版本
func Check(ctx context.Context, id string, version, policyVersion int64) error {
	s, err := Current(ctx, id)
	if err != nil {
		return err
	}
	if s.Version != version || s.PolicyVersion != policyVersion {
		return apperrors.ErrDynamicClientUnavailable
	}
	return nil
}

// policy 加载包含可选行锁定的动态注册策略版本
func policy(ctx context.Context, db database.RowQuerier, lock bool) (int64, error) {
	query := "SELECT enabled,version FROM oidc_metadata_policy WHERE id=1"
	if lock {
		query = data.StrConcat(query, " FOR SHARE")
	}
	var enabled bool
	var version int64
	if err := db.QueryRowContext(ctx, query).Scan(&enabled, &version); err != nil {
		return 0, metadataStorageFailure(err, "dynamic.policy.read")
	}
	if !enabled {
		return 0, apperrors.ErrDynamicClientUnavailable
	}
	return version, nil
}

// resolve 获取并提交一个共享的动态应用元数据快照
func (r *Registry) resolve(ctx context.Context, id string) (*Snapshot, error) {
	if _, err := cimd.Identifier(id); err != nil {
		return nil, apperrors.ErrDynamicClientUnavailable
	}
	db := database.ForContext(ctx).DB().DB
	pv, err := policy(ctx, db, false)
	if err != nil {
		return nil, err
	}
	before, err := read(ctx, db, id, false)
	if err != nil {
		return nil, err
	}
	if before != nil && before.Blocked {
		return nil, apperrors.ErrDynamicClientUnavailable
	}
	if before != nil && !before.Invalid && before.PolicyVersion == pv && before.ExpiresAt.After(time.Now()) {
		return before, nil
	}

	if r == nil || r.fetch == nil || r.allow == nil {
		return nil, apperrors.ErrClientMetadataUnavailable
	}
	if allowed, err := r.allow(ctx, id); err != nil {
		return nil, err
	} else if !allowed {
		return nil, apperrors.ErrClientMetadataUnavailable
	}

	// 在快照提交事务之外获取文档
	document, fetchErr := r.fetch(ctx, id)
	if fetchErr != nil {
		if errors.Is(fetchErr, apperrors.ErrClientMetadataIdentity) {
			// 撤销与调用者连接无关的不匹配元数据
			revokeContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if err := invalidate(revokeContext, id); err != nil {
				return nil, err
			}
		}
		return nil, fetchErr
	}
	if document.Metadata.ClientID != id || document.FetchedAt.IsZero() {
		return nil, apperrors.ErrDynamicClientUnavailable
	}
	document.ExpiresAt = maxSnapshotExpiry(document.FetchedAt, document.ExpiresAt)
	return commitSnapshot(ctx, id, pv, before, document)
}

// RevokeSQL 在调用者事务中撤销动态应用的授权
func RevokeSQL(ctx context.Context, tx database.Transaction, clientID string) error {
	if err := repository.EndRPSessions(ctx, tx, repository.RPSessionScope{ClientID: clientID}); err != nil {
		return metadataStorageFailure(err, "dynamic.revoke")
	}
	scope := repository.TokenGrantScope{ClientID: &clientID, IncludeRevoked: true}
	if _, err := repository.RevokeTokenGrants(ctx, tx, scope); err != nil {
		return metadataStorageFailure(err, "dynamic.revoke")
	}
	if _, err := database.ExecBuilder(ctx, tx, builder.Postgres().From("consents").Delete(builder.Eq{"client_id": clientID})); err != nil {
		return metadataStorageFailure(err, "dynamic.revoke")
	}
	requests := builder.Postgres().From("oidc_requests").Delete(builder.Expr(data.StrConcat(requestClientIDExpression, "=?"), clientID))
	if _, err := database.ExecBuilder(ctx, tx, requests); err != nil {
		return metadataStorageFailure(err, "dynamic.revoke")
	}
	return nil
}

// invalidate 使动态应用无效并撤销其现有的授权
func invalidate(ctx context.Context, id string) error {
	return transactMetadata(ctx, "dynamic.invalidate", func(tx database.Transaction) error {
		return invalidateLocked(ctx, tx, id)
	})
}

// invalidateLocked 撤销该应用的权限并使该应用的元数据失效
func invalidateLocked(ctx context.Context, tx database.Transaction, id string) error {
	var exists string
	if err := tx.QueryRowContext(ctx, "SELECT id FROM oidc_clients WHERE id=$1 AND dynamic FOR UPDATE", id).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return metadataStorageFailure(err, "dynamic.invalidate.client")
	}
	s, err := read(ctx, tx, id, true)
	if err != nil {
		return err
	}
	if s == nil {
		return apperrors.ErrDynamicClientUnavailable
	}
	if s.Invalid {
		return nil
	}

	// 使动态元数据失效时同步撤销已有授权，并记录失效原因
	if err := RevokeSQL(ctx, tx, id); err != nil {
		return err
	}
	if _, err := database.ExecBuilder(ctx, tx, builder.Postgres().
		Update(builder.Eq{
			"invalid":  true,
			"version":  builder.Incr(1),
			"revision": builder.Incr(1),
		}).From("oidc_client_metadata").Where(builder.Eq{"client_id": id})); err != nil {
		return metadataStorageFailure(err, "dynamic.invalidate.write")
	}
	s.Version++
	return audit(ctx, tx, s, auditevent.OIDCDynamicMetadataMismatch)
}

// audit 记录动态应用元数据事件
func audit(ctx context.Context, tx database.Transaction, s *Snapshot, event string) error {
	record := repository.AuditRecord(ctx, "", s.ID, event, "")
	record.Details = map[string]any{"version": s.Version, "policy_version": s.PolicyVersion}
	return metadataStorageFailure(repository.WriteAudit(ctx, tx, record), "dynamic.audit")
}

// ValidateSQL 验证调用者事务中的动态策略和应用版本
func ValidateSQL(ctx context.Context, tx database.Transaction, id string, version, policyVersion int64, refreshing bool) error {
	pv, err := policy(ctx, tx, true)
	if err != nil {
		return err
	}
	if pv != policyVersion || version < 1 {
		return apperrors.ErrDynamicClientUnavailable
	}
	var currentVersion, currentPolicy int64
	var blocked, invalid, refresh bool
	const statement = "SELECT version,policy_version,blocked,invalid,(metadata->>'refresh')::boolean FROM oidc_client_metadata WHERE client_id=$1 FOR SHARE"
	err = tx.QueryRowContext(ctx, statement, id).Scan(&currentVersion, &currentPolicy, &blocked, &invalid, &refresh)
	if err != nil {
		return metadataLookupFailure(err, "dynamic.validate.snapshot")
	}
	if blocked || invalid || currentVersion != version || currentPolicy != policyVersion || refreshing && !refresh {
		return apperrors.ErrDynamicClientUnavailable
	}
	return nil
}

// SetBlockedSQL 在调用者事务中更改动态应用的阻塞状态
func SetBlockedSQL(ctx context.Context, tx database.Transaction, reference string, version int64, blocked bool) (*Snapshot, error) {
	var id string
	const lookup = "SELECT c.id FROM oidc_clients c JOIN oidc_client_metadata m ON m.client_id=c.id WHERE m.id=$1 AND c.dynamic FOR UPDATE OF c"
	if err := tx.QueryRowContext(ctx, lookup, reference).Scan(&id); err != nil {
		return nil, metadataLookupFailure(err, "dynamic.block.lookup")
	}
	s, err := read(ctx, tx, id, true)
	if err != nil {
		return nil, err
	}
	if s == nil {
		return nil, apperrors.ErrDynamicClientUnavailable
	}
	if s.Version != version {
		return nil, apperrors.ErrDynamicClientConflict
	}

	// 目标状态相同时直接返回，实际切换时撤销已有授权并使元数据快照过期
	if s.Blocked == blocked {
		return s, nil
	}

	if err := RevokeSQL(ctx, tx, id); err != nil {
		return nil, err
	}
	if _, err := database.ExecBuilder(ctx, tx, builder.Postgres().
		Update(builder.Eq{
			"blocked":    blocked,
			"invalid":    true,
			"version":    builder.Incr(1),
			"revision":   builder.Incr(1),
			"expires_at": builder.Expr("clock_timestamp()"),
		}).From("oidc_client_metadata").Where(builder.Eq{"client_id": id})); err != nil {
		return nil, metadataStorageFailure(err, "dynamic.block.write")
	}
	s.Version++
	s.Revision++
	s.Blocked, s.Invalid, s.ExpiresAt = blocked, true, time.Now().UTC()
	return s, nil
}
