package dynamic

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"github.com/lib/pq"
)

// dynamicFailureQuery 在注入选定的存储中断之前，返回有效的前提行
func dynamicFailureQuery(stage string, cause error, query string) (driver.Rows, error) {
	if strings.Contains(query, "FROM oidc_metadata_policy") {
		if stage == "validation policy" || stage == "commit policy" {
			return nil, cause
		}

		return testutil.SQLRows([]string{"enabled", "version"}, []driver.Value{true, int64(1)}), nil
	}

	if strings.Contains(query, "SELECT dynamic,disabled") {
		if stage == "commit client" {
			return nil, cause
		}

		return testutil.SQLRows([]string{"dynamic", "disabled"}, []driver.Value{true, false}), nil
	}

	if strings.Contains(query, "FOR UPDATE OF c") || strings.Contains(query, "SELECT id FROM oidc_clients") {
		if stage == "block lookup" {
			return nil, cause
		}

		return testutil.SQLRows([]string{"id"}, []driver.Value{"https://failure.example/metadata"}), nil
	}

	return nil, cause
}

// runDynamicFailure 执行原始的公共操作或正在测试的快照提交阶段
func runDynamicFailure(ctx context.Context, tx *sql.Tx, stage string) error {
	const id = "https://failure.example/metadata"

	switch stage {
	case "validation policy", "validation snapshot":
		return ValidateSQL(ctx, tx, id, 1, 1, true)
	case "block lookup", "block snapshot":
		_, err := SetBlockedSQL(ctx, tx, "reference", 1, true)
		return err
	case "invalidate snapshot":
		return invalidate(ctx, id)
	case "capacity":
		return persistClient(ctx, tx, nil, &Snapshot{ClientID: id}, snapshotJSON{})
	default:
		_, _, err := lockSnapshot(ctx, tx, id, 1)
		return err
	}
}

// TestDynamicTransactionStorageFailures 将基础设施错误与过时的元数据权限区分开来
func TestDynamicTransactionStorageFailures(t *testing.T) {
	for _, stage := range []string{"validation policy", "validation snapshot", "block lookup", "block snapshot",
		"commit client", "commit policy", "commit snapshot", "invalidate snapshot", "capacity"} {
		t.Run(stage, func(t *testing.T) {
			previous := database.E
			t.Cleanup(func() { database.E = previous })
			cause := &pq.Error{Code: "08006", Message: "private connection diagnostic"}
			database.E = testutil.SQLEngine(t, testutil.SQLFixture{
				Query: func(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
					return dynamicFailureQuery(stage, cause, query)
				},
				Exec: func(context.Context, string, []driver.NamedValue) (driver.Result, error) {
					return driver.RowsAffected(1), nil
				},
			})
			tx, err := database.E.DB().DB.BeginTx(context.Background(), nil)

			if err != nil {
				t.Fatal(err)
			}

			defer tx.Rollback()
			err = runDynamicFailure(context.Background(), tx, stage)
			var original *pq.Error

			if !errors.Is(err, apperrors.ErrServiceUnavailable) || errors.Is(err, apperrors.ErrDynamicClientUnavailable) ||
				!errors.Is(err, cause) || !errors.As(err, &original) || original != cause {
				t.Fatal("storage fault became invalid application authority or lost its cause", err)
			}
		})
	}
}
