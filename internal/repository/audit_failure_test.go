package repository_test

import (
	"context"
	"database/sql/driver"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/infra/logger"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"github.com/lib/pq"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// TestAuditPersistenceFailureIsLoggedOnce 检查失败，最佳努力插入，报告安全诊断
func TestAuditPersistenceFailureIsLoggedOnce(t *testing.T) {
	previousDB, previousLogger := database.E, logger.L
	t.Cleanup(func() { database.E, logger.L = previousDB, previousLogger })
	cause := &pq.Error{Code: "08006", Message: "private database diagnostic"}
	database.E = testutil.SQLEngine(t, testutil.SQLFixture{
		Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) { return nil, cause },
		Exec:  func(context.Context, string, []driver.NamedValue) (driver.Result, error) { return nil, cause },
	})
	core, logs := observer.New(zap.ErrorLevel)
	logger.L = zap.New(core)
	repository.PersistAudit(context.Background(), repository.AuditRecord(context.Background(), "", "", "auth.rejected", "192.0.2.1"))
	if logs.Len() != 1 {
		t.Fatal("audit failure was hidden or logged repeatedly", logs.Len())
	}
	fields := logs.All()[0].ContextMap()
	if fields["error"] != "audit persistence unavailable" || fields["operation"] != "audit.persist" {
		t.Fatal("audit failure did not use stable diagnostics", fields)
	}
}
