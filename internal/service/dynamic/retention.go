package dynamic

import (
	"context"
	"errors"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"go.gh.ink/toolbox/data"
	"xorm.io/builder"
)

// unusedClientPredicate 保留所有有未处理请求、授权同意、令牌或依赖方会话的应用
var unusedClientPredicate = data.StrConcat(`NOT EXISTS(SELECT 1 FROM consents WHERE client_id=c.id)
	AND NOT EXISTS(SELECT 1 FROM oidc_tokens WHERE client_id=c.id)
	AND NOT EXISTS(SELECT 1 FROM oidc_refresh WHERE client_id=c.id)
	AND NOT EXISTS(SELECT 1 FROM oidc_rp_sessions WHERE client_id=c.id)
	AND NOT EXISTS(SELECT 1 FROM oidc_requests WHERE `, requestClientIDExpression, `=c.id)`)

var unusedClientEligibilitySQL = data.StrConcat(`SELECT NOT m.blocked AND m.expires_at<clock_timestamp() AND `, unusedClientPredicate, `
	FROM oidc_clients c JOIN oidc_client_metadata m ON m.client_id=c.id WHERE c.id=$1`)

// DeleteUnusedSQL 在调用者的事务中移除一个已过期、未被封锁且未使用的应用
func DeleteUnusedSQL(ctx context.Context, tx database.Transaction, reference string, version int64) (*Snapshot, error) {
	var id string
	const lookup = `SELECT c.id FROM oidc_clients c JOIN oidc_client_metadata m ON m.client_id=c.id
		WHERE m.id=$1 AND c.dynamic FOR UPDATE OF c`

	if err := tx.QueryRowContext(ctx, lookup, reference).Scan(&id); err != nil {
		return nil, metadataLookupFailure(err, "dynamic.delete.lookup")
	}

	snapshot, err := read(ctx, tx, id, true)

	if err != nil {
		return nil, err
	}

	if snapshot == nil {
		return nil, apperrors.ErrDynamicClientUnavailable
	}

	if snapshot.Version != version {
		return nil, apperrors.ErrDynamicClientConflict
	}

	// 在客户端锁定后重新检查保留机制，排除新的授权和授权同意操作
	var removable bool

	if err := tx.QueryRowContext(ctx, unusedClientEligibilitySQL, id).Scan(&removable); err != nil {
		return nil, metadataStorageFailure(err, "dynamic.delete.authority")
	}

	if !removable {
		return nil, apperrors.WithResourceID(apperrors.WithContext(apperrors.ErrDynamicClientRetained, "dynamic.delete"), reference)
	}

	if _, err := database.ExecBuilder(ctx, tx, builder.Postgres().Delete(builder.Eq{"id": id, "dynamic": true}).From("oidc_clients")); err != nil {
		return nil, metadataStorageFailure(err, "dynamic.delete")
	}

	return snapshot, nil
}

// pruneCandidate 保留在锁定一个未使用的应用时发现的乐观引用
type pruneCandidate struct {
	reference string
	version   int64
}

var unusedClientCandidatesSQL = data.StrConcat(`SELECT m.id,m.version FROM oidc_clients c JOIN oidc_client_metadata m ON m.client_id=c.id
	WHERE c.dynamic AND NOT m.blocked AND m.expires_at<now()-interval '1 day' AND `, unusedClientPredicate, `
	ORDER BY m.expires_at LIMIT 500 FOR UPDATE OF c SKIP LOCKED`)

// pruneCandidates 锁定一个受限制的批次，无需等待有活跃事务的应用程序
func pruneCandidates(ctx context.Context, tx database.Transaction) ([]pruneCandidate, error) {
	rows, err := tx.QueryContext(ctx, unusedClientCandidatesSQL)

	if err != nil {
		return nil, metadataStorageFailure(err, "dynamic.retention.select")
	}

	defer rows.Close()
	var candidates []pruneCandidate

	for rows.Next() {
		var candidate pruneCandidate

		if err := rows.Scan(&candidate.reference, &candidate.version); err != nil {
			return nil, metadataStorageFailure(err, "dynamic.retention.scan")
		}

		candidates = append(candidates, candidate)
	}

	return candidates, metadataStorageFailure(rows.Err(), "dynamic.retention.rows")
}

// PruneUnused 在保留注册块和活跃应用权限的同时，对过期的未使用注册信息进行恢复
func PruneUnused(ctx context.Context) (int, error) {
	var removed int
	err := transactMetadata(ctx, "dynamic.retention", func(tx database.Transaction) error {
		var err error
		removed, err = pruneUnused(ctx, tx)
		return err
	})
	if err != nil {
		return 0, err
	}
	return removed, nil
}

// pruneUnused 在当前保留事务下移除符合条件的注册信息
func pruneUnused(ctx context.Context, tx database.Transaction) (int, error) {
	candidates, err := pruneCandidates(ctx, tx)

	if err != nil {
		return 0, err
	}

	removed := 0

	for _, candidate := range candidates {
		// 删除前按候选项的版本复核，已经被使用或被修改的动态应用留待后续处理
		snapshot, err := DeleteUnusedSQL(ctx, tx, candidate.reference, candidate.version)

		if errors.Is(err, apperrors.ErrDynamicClientRetained) || errors.Is(err, apperrors.ErrDynamicClientConflict) {
			continue
		}

		if err != nil {
			return 0, err
		}

		if err := audit(ctx, tx, snapshot, auditevent.OIDCDynamicMetadataExpired); err != nil {
			return 0, metadataStorageFailure(err, "dynamic.retention.audit")
		}

		removed++
	}

	return removed, nil
}
