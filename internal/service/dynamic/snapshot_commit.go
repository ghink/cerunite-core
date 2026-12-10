package dynamic

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/protocol/cimd"

	"go.gh.ink/json"
	"go.gh.ink/toolbox/data"
	"xorm.io/builder"
)

// commitSnapshot 锁定已发现的客户端并提交验证后的元数据快照
func commitSnapshot(ctx context.Context, id string, pv int64, before *Snapshot, document cimd.Document) (*Snapshot, error) {
	var result *Snapshot
	err := transactMetadata(ctx, "dynamic.commit", func(tx database.Transaction) error {
		var err error
		result, err = refreshSnapshot(ctx, tx, id, pv, before, document)
		return err
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// refreshSnapshot 在调用者的事务下应用经过验证的元数据版本
func refreshSnapshot(
	ctx context.Context, tx database.Transaction, id string, pv int64, before *Snapshot, document cimd.Document,
) (*Snapshot, error) {
	current, newClient, err := lockSnapshot(ctx, tx, id, pv)
	if err != nil {
		return nil, err
	}

	// 拒绝被替换的获取，或重新使用已经提交的新的快照
	if before != nil && (current == nil || before.Revision != current.Revision) || before == nil && current != nil {
		if current != nil && !current.Invalid && !current.Blocked && current.PolicyVersion == pv && current.ExpiresAt.After(time.Now()) {
			return current, nil
		}
		return nil, apperrors.ErrClientMetadataUnavailable
	}
	if newClient != (current == nil) {
		return nil, apperrors.ErrDynamicClientUnavailable
	}

	next, changed := versionSnapshot(id, pv, current, document)
	if current != nil && changed {
		if err := RevokeSQL(ctx, tx, id); err != nil {
			return nil, err
		}
	}
	if err := persistSnapshot(ctx, tx, current, next, changed); err != nil {
		return nil, err
	}
	return next, nil
}

// lockSnapshot 在快照更新之前锁定客户端、策略和存储的元数据
func lockSnapshot(ctx context.Context, tx database.Transaction, id string, pv int64) (*Snapshot, bool, error) {
	// 在当前事务中取得约定的锁，同一资源的并发操作依次读取并修改状态
	if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,7649012))", id); err != nil {
		return nil, false, metadataStorageFailure(err, "dynamic.commit.lock")
	}
	var dynamic, disabled bool
	err := tx.QueryRowContext(ctx, "SELECT dynamic,disabled FROM oidc_clients WHERE id=$1 FOR UPDATE", id).Scan(&dynamic, &disabled)
	newClient := errors.Is(err, sql.ErrNoRows)
	if err != nil && !newClient {
		return nil, false, metadataStorageFailure(err, "dynamic.commit.client")
	}
	if !newClient && (!dynamic || disabled) {
		return nil, false, apperrors.ErrDynamicClientUnavailable
	}
	currentPolicy, err := policy(ctx, tx, true)
	if err != nil {
		return nil, false, err
	}
	if currentPolicy != pv {
		return nil, false, apperrors.ErrDynamicClientUnavailable
	}

	current, err := read(ctx, tx, id, true)
	if err != nil {
		return nil, false, err
	}
	if current != nil && current.Blocked {
		return nil, false, apperrors.ErrDynamicClientUnavailable
	}
	return current, newClient, nil
}

// versionSnapshot 为经过验证的元数据分配下一个获取修订版本和安全版本
func versionSnapshot(id string, pv int64, current *Snapshot, document cimd.Document) (*Snapshot, bool) {
	next := &Snapshot{
		ID: data.StrConcat("dc_", security.Token()), ClientID: id, Version: 1, Revision: 1, PolicyVersion: pv,
		Metadata: document.Metadata, Fingerprint: document.Metadata.Fingerprint(),
		FetchedAt: document.FetchedAt, ExpiresAt: document.ExpiresAt,
	}
	changed := current == nil
	if current != nil {
		next.ID, next.Version, next.Revision = current.ID, current.Version, current.Revision+1
		changed = current.Invalid || current.PolicyVersion != pv || current.Fingerprint != next.Fingerprint
		if changed {
			next.Version++
		}
	}
	return next, changed
}

// snapshotJSON 存储编码后的元数据及客户端配置字段
type snapshotJSON struct {
	metadata  string
	redirects string
	scopes    string
}

// encodeSnapshot 在写入任何快照之前，检查每个 JSON 字段
func encodeSnapshot(next *Snapshot) (snapshotJSON, error) {
	metadata, err := json.Marshal(next.Metadata)
	if err != nil {
		return snapshotJSON{}, apperrors.WithContext(apperrors.WithCause(apperrors.ErrClientMetadataUnavailable, err), "metadata.encode")
	}
	redirects, err := json.Marshal(next.Metadata.Redirects)
	if err != nil {
		return snapshotJSON{}, apperrors.WithContext(apperrors.WithCause(apperrors.ErrClientMetadataUnavailable, err), "metadata.redirects")
	}
	scopes, err := json.Marshal(next.Metadata.Scopes)
	if err != nil {
		return snapshotJSON{}, apperrors.WithContext(apperrors.WithCause(apperrors.ErrClientMetadataUnavailable, err), "metadata.scopes")
	}
	return snapshotJSON{metadata: string(metadata), redirects: string(redirects), scopes: string(scopes)}, nil
}

// persistSnapshot 在调用者事务中保存客户端设置和版本化的元数据
func persistSnapshot(ctx context.Context, tx database.Transaction, current, next *Snapshot, changed bool) error {
	encoded, err := encodeSnapshot(next)
	if err != nil {
		return err
	}

	// 在同一事务中保存可用于授权的客户端记录和对应的元数据快照
	if err := persistClient(ctx, tx, current, next, encoded); err != nil {
		return err
	}

	const statement = `INSERT INTO oidc_client_metadata(client_id,id,version,revision,policy_version,fingerprint,metadata,fetched_at,
		expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT(client_id) DO UPDATE SET version=EXCLUDED.version,revision=EXCLUDED.revision,
		policy_version=EXCLUDED.policy_version,fingerprint=EXCLUDED.fingerprint,metadata=EXCLUDED.metadata,
		fetched_at=EXCLUDED.fetched_at,expires_at=EXCLUDED.expires_at,invalid=false`
	_, err = tx.ExecContext(ctx, statement,
		next.ClientID, next.ID, next.Version, next.Revision, next.PolicyVersion, next.Fingerprint,
		encoded.metadata, next.FetchedAt, next.ExpiresAt)
	if err != nil {
		return metadataStorageFailure(err, "dynamic.snapshot.write")
	}
	if changed {
		if err := audit(ctx, tx, next, auditevent.OIDCDynamicMetadataChanged); err != nil {
			return err
		}
	}
	return nil
}

// persistClient 在快照事务中插入或更新公共客户端设置
func persistClient(ctx context.Context, tx database.Transaction, current, next *Snapshot, encoded snapshotJSON) error {
	if current == nil {
		// 在插入新客户端之前，强制所有实例具有相同的注册表容量
		if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(764901201)"); err != nil {
			return metadataStorageFailure(err, "dynamic.capacity.lock")
		}
		var count int
		query := builder.Postgres().Select("count(*)").From("oidc_client_metadata")
		if err := database.ScanBuilder(ctx, tx, query, &count); err != nil {
			return metadataStorageFailure(err, "dynamic.capacity.read")
		}
		if count >= 10000 {
			return apperrors.ErrClientMetadataUnavailable
		}

		client := builder.Eq{
			"id": next.ClientID, "name": next.Metadata.Name, "kind": "public", "dynamic": true,
			"redirects": encoded.redirects, "allowed_scopes": encoded.scopes,
			"secret_hash": "", "logout_redirects": "[]", "require_mfa": false, "max_session_age_seconds": 0,
			"access_token_seconds": 600, "id_token_seconds": 600, "refresh_token_days": 30,
		}
		_, err := database.ExecBuilder(ctx, tx, builder.Postgres().Insert(client).Into("oidc_clients"))
		return metadataStorageFailure(err, "dynamic.client.insert")
	}

	// 元数据的主页等展示链接不在客户端表中，只有实际写入的字段变化才推进应用修订号
	before, after := current.Metadata, next.Metadata
	if before.Name == after.Name && slices.Equal(before.Redirects, after.Redirects) && slices.Equal(before.Scopes, after.Scopes) {
		return nil
	}
	oldClient := model.Client{Redirects: before.Redirects, AllowedScopes: before.Scopes}
	newClient := model.Client{Redirects: after.Redirects, AllowedScopes: after.Scopes}
	deviceIncrement := 0
	if !oldClient.SameGrantAuthority(newClient) {
		deviceIncrement = 1
	}
	_, err := database.ExecBuilder(ctx, tx, builder.Postgres().
		Update(builder.Eq{
			"name":           after.Name,
			"redirects":      encoded.redirects,
			"allowed_scopes": encoded.scopes,
			"revision":       builder.Incr(1),
			"device_version": builder.Incr(deviceIncrement),
		}).From("oidc_clients").Where(builder.Eq{"id": next.ClientID, "dynamic": true}))
	return metadataStorageFailure(err, "dynamic.client.update")
}
