package admin

import (
	"context"
	"errors"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"go.gh.ink/json"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/service/dynamic"
	"xorm.io/xorm"
)

// ListDynamicClients 返回一页已发现的动态应用程序
func ListDynamicClients(ctx context.Context, engine *xorm.Engine, page model.Page) ([]dynamicClientView, int64, error) {
	const query = `WITH page AS (
		SELECT id,client_id,version,blocked,invalid,fetched_at,expires_at,metadata
		FROM oidc_client_metadata ORDER BY fetched_at DESC,id LIMIT $1 OFFSET $2
	) SELECT (SELECT count(*) FROM oidc_client_metadata),
		COALESCE(json_agg(page ORDER BY fetched_at DESC,id), '[]'::json) FROM page`
	var total int64
	var raw []byte
	err := engine.DB().DB.QueryRowContext(ctx, query, page.Size, page.Offset()).Scan(&total, &raw)
	if err != nil {
		return nil, 0, apperrors.WithContext(apperrors.WithCause(apperrors.ErrServiceUnavailable, err), "dynamic.list.query")
	}

	var items []dynamicClientView
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, 0, apperrors.WithContext(apperrors.WithCause(apperrors.ErrServiceUnavailable, err), "dynamic.list.decode")
	}

	return items, total, nil
}

// dynamicClientView 包含存储的发现和审核标志的元数据
type dynamicClientView struct {
	ID        string    `json:"id"`
	ClientID  string    `json:"client_id"`
	Version   int64     `json:"version"`
	Blocked   bool      `json:"blocked"`
	Invalid   bool      `json:"invalid"`
	FetchedAt time.Time `json:"fetched_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Metadata  any       `json:"metadata"`
}

// UpdateDynamicClient 解锁或锁定发现的应用
func UpdateDynamicClient(ctx context.Context, engine *xorm.Engine, source OperationAuthority, id string, version int64, blocked bool) error {
	if version < 1 {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "admin.update_dynamic_client")
	}

	event := auditevent.AdminDynamicClientBlocked

	if !blocked {
		event = auditevent.AdminDynamicClientUnblocked
	}

	// 从有效修订版本中提取审计字段，同时保留元数据权限验证
	err := writeAudited(ctx, engine, source.mutation(ctx), event, id,
		func(tx *xorm.Session, _ *model.User, record *model.Audit) error {
			snapshot, err := dynamic.SetBlockedSQL(ctx, database.TransactionOf(tx), id, version, blocked)

			if errors.Is(err, apperrors.ErrDynamicClientConflict) {
				return apperrors.ErrDynamicApplicationChanged
			}

			if errors.Is(err, apperrors.ErrDynamicClientUnavailable) {
				return apperrors.ErrResourceNotFound
			}

			if err == nil {
				fields := []string{}
				if snapshot.Version != version {
					fields = append(fields, "blocked")
				}
				setAuditChanges(record, fields)
			}
			return err
		})

	return resourceFailure(err, "admin.dynamic.update", id)
}

// DeleteDynamicClient 在不丢弃保留的权限的情况下，移除与版本匹配的过期注册
func DeleteDynamicClient(ctx context.Context, engine *xorm.Engine, source OperationAuthority, id string, version int64) error {
	if version < 1 {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "admin.delete_dynamic_client")
	}

	// 在写入事务内复核操作者的权限，并让审计记录与资源变更一同提交
	err := writeAudited(ctx, engine, source.mutation(ctx), auditevent.AdminDynamicClientDeleted, id,
		func(tx *xorm.Session, _ *model.User, record *model.Audit) error {
			_, err := dynamic.DeleteUnusedSQL(ctx, database.TransactionOf(tx), id, version)

			if errors.Is(err, apperrors.ErrDynamicClientConflict) {
				return apperrors.ErrDynamicApplicationChanged
			}

			if errors.Is(err, apperrors.ErrDynamicClientUnavailable) {
				return apperrors.ErrResourceNotFound
			}

			setAuditChanges(record, []string{"metadata"})
			return err
		})

	return resourceFailure(err, "admin.dynamic.delete", id)
}
