// Package authrequest 加载由身份验证和授权共享的持久记录
package authrequest

import (
	"context"
	"database/sql"
	"errors"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	"go.gh.ink/json"
	"xorm.io/builder"
)

// Source 标识实时授权请求的浏览器绑定和应用
type Source struct {
	// Binding 标识原始浏览器来源摘要
	Binding string
	// ClientID 标识发起请求的应用
	ClientID string
	// MetadataVersion 将动态请求绑定到其应用版本
	MetadataVersion int64
	// MetadataPolicyVersion 将动态请求绑定到当前元数据策略
	MetadataPolicyVersion int64
}

// LookupFailure 区分已结束的授权请求和读取其状态时的失败情况
func LookupFailure(err error, expired *apperrors.Fault, operation string) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, context.DeadlineExceeded):
		err = apperrors.WithCause(apperrors.ErrServiceUnavailable, err)
	case apperrors.ServerFailure(err):
		return apperrors.WithContext(err, operation)
	case errors.Is(err, sql.ErrNoRows), errors.Is(err, apperrors.ErrRecordNotFound),
		errors.Is(err, apperrors.ErrDynamicClientUnavailable), errors.Is(err, apperrors.ErrAuthenticationDenied):
		err = apperrors.WithCause(expired, err)
	case !apperrors.Known(err):
		err = apperrors.WithCause(apperrors.ErrInternal, err)
	}
	return apperrors.WithContext(err, operation)
}

// Read 在调用者的所需表示中加载一个实时授权请求
func Read(ctx context.Context, db database.RowQuerier, id string, result any) error {
	_, err := ReadRevision(ctx, db, id, result)
	return err
}

// ReadRevision 加载包含当前版本的实时授权请求
func ReadRevision(ctx context.Context, db database.RowQuerier, id string, result any) (int64, error) {
	var raw string
	var revision int64
	query := builder.Postgres().Select("data", "revision").From("oidc_requests").
		Where(builder.Eq{"id": id}.And(builder.Expr("expires_at>clock_timestamp()")))
	if err := database.ScanBuilder(ctx, db, query, &raw, &revision); err != nil {
		return 0, err
	}
	return revision, model.DecodeStoredJSON([]byte(raw), result)
}

// Update 以预期版本替换现有的授权请求
func Update(ctx context.Context, tx database.Transaction, id string, revision int64, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	result, err := database.ExecBuilder(ctx, tx, builder.Postgres().Update(builder.Eq{"data": string(raw), "revision": builder.Incr(1)}).
		From("oidc_requests").
		Where(builder.And(builder.Eq{"id": id, "revision": revision}, builder.Expr("expires_at>clock_timestamp()"))))
	return requireCurrent(result, err)
}

// Delete 在预期的修订版本下移除一个实时请求
func Delete(ctx context.Context, db database.Transaction, id string, revision int64) error {
	result, err := database.ExecBuilder(ctx, db, builder.Postgres().
		Delete(builder.And(builder.Eq{"id": id, "revision": revision}, builder.Expr("expires_at>clock_timestamp()"))).
		From("oidc_requests"))
	return requireCurrent(result, err)
}

// requireCurrent 验证授权决策是否改变了预期的记录
func requireCurrent(result sql.Result, err error) error {
	if err != nil {
		return err
	}

	// 授权决定只应改变一条待处理记录，未命中时按交互已被处理返回
	updated, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if updated != 1 {
		return apperrors.ErrInteractionConsumed
	}
	return nil
}

// ApplicationSource 仅读取将浏览器身份验证与授权请求绑定的所需字段
func ApplicationSource(ctx context.Context, db database.RowQuerier, id string) (Source, error) {
	var record struct {
		MetadataVersion       int64  `json:"metadata_version"`
		MetadataPolicyVersion int64  `json:"metadata_policy_version"`
		Binding               string `json:"binding"`
		Auth                  struct {
			ClientID string `json:"client_id"`
		} `json:"auth"`
	}
	if err := Read(ctx, db, id, &record); err != nil {
		return Source{}, err
	}
	return Source{
		Binding: record.Binding, ClientID: record.Auth.ClientID,
		MetadataVersion: record.MetadataVersion, MetadataPolicyVersion: record.MetadataPolicyVersion,
	}, nil
}

// DeviceSource 读取当前应用权限和绑定信息，用于待处理的设备交互
func DeviceSource(ctx context.Context, db database.RowQuerier, id string) (Source, error) {
	var source Source
	query := `SELECT i.binding,d.client_id FROM oidc_device_interactions i
JOIN oidc_device_authorisations d ON d.id=i.authorisation_id AND d.status='pending' AND d.expires_at>clock_timestamp()
JOIN oidc_clients c ON c.id=d.client_id AND c.device_version=d.client_version AND c.allow_device_authorisation AND NOT c.disabled
JOIN oidc_device_policy p ON p.id=1 AND p.enabled AND p.version=d.policy_version
WHERE i.id=$1 AND i.expires_at>clock_timestamp()`
	err := db.QueryRowContext(ctx, query, id).Scan(&source.Binding, &source.ClientID)
	return source, err
}
