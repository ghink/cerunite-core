package repository

import (
	"context"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/infra/logger"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"go.uber.org/zap"
)

// AuditFailure 在持久化之前，根据路由和源地址记录被拒绝的请求
func AuditFailure(ctx context.Context, record *model.Audit, route string) {
	limit, window := 20, time.Minute
	if record.Event == auditevent.SecurityRateLimited {
		limit, window = 1, 5*time.Minute
	}
	allowed, err := cache.Allow(ctx, "audit-rejection", strings.Join([]string{record.Event, route, record.IP}, "\x00"), limit, window)
	if err != nil {
		logger.L.Error("audit rejection limit unavailable", logger.FailureFields(apperrors.WithContext(err, "audit.limit"))...)
		return
	}
	if !allowed {
		return
	}
	PersistAudit(ctx, record)
}

// PersistAudit 尝试写入最佳努力审计记录，并在出现持久化失败时报告
func PersistAudit(ctx context.Context, record *model.Audit) {
	if database.ForContext(ctx) == nil {
		return
	}
	if err := database.TransactSQL(ctx, database.ForContext(ctx).DB().DB, nil, func(tx database.Transaction) error {
		return WriteAudit(ctx, tx, record)
	}); err != nil {
		failure := apperrors.WithContext(apperrors.WithCause(apperrors.ErrAuditPersistence, err), "audit.persist")
		fields := append(logger.FailureFields(failure), zap.String("event", record.Event))
		logger.L.Error("audit event could not be persisted", fields...)
	}
}
