package dynamic

import (
	"context"
	"database/sql"
	"errors"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// metadataStorageFailure 在不导致服务中断的情况下保留基础设施原因，同时不撤销应用程序权限
func metadataStorageFailure(err error, operation string) error {
	if err == nil || errors.Is(err, apperrors.ErrDynamicClientUnavailable) {
		return err
	}
	return apperrors.WithContext(apperrors.WithCause(apperrors.ErrServiceUnavailable, err), operation)
}

// metadataLookupFailure 区分缺失的应用程序和查找失败的情况
func metadataLookupFailure(err error, operation string) error {
	if errors.Is(err, sql.ErrNoRows) {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrDynamicClientUnavailable, err), operation)
	}
	return metadataStorageFailure(err, operation)
}

// transactMetadata 在开启或执行元数据事务时，对失败情况进行分类
func transactMetadata(ctx context.Context, operation string, work func(database.Transaction) error) error {
	var workErr error

	// 回调中的数据库步骤共用同一事务，返回错误时整笔操作回滚
	err := database.TransactSQL(ctx, database.ForContext(ctx).DB().DB, nil, func(tx database.Transaction) error {
		workErr = work(tx)
		return workErr
	})
	if workErr != nil {
		return workErr
	}
	return metadataStorageFailure(err, operation)
}
