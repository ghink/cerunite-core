package cron

import (
	"context"
	"database/sql/driver"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/infra/logger"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// retentionStatements 在测试数据库中用指定函数响应每条数据保留语句
func retentionStatements(t *testing.T, answer func(ctx context.Context, table string, limit int64) (driver.Result, error)) {
	t.Helper()
	previous := database.E
	t.Cleanup(func() { database.E = previous })

	database.E = testutil.SQLEngine(t, testutil.SQLFixture{Exec: func(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
		table, _, _ := strings.Cut(strings.TrimPrefix(query, "DELETE FROM "), " ")
		limit, _ := args[0].Value.(int64)
		return answer(ctx, table, limit)
	}})
}

// retentionTables 按执行顺序列出每个保留规则的表格
func retentionTables() []string {
	tables := []string{}
	for _, rule := range retentionRules() {
		tables = append(tables, rule.table)
	}
	return tables
}

// TestRetentionRepeatsOnlyFullBatches 在批次已满时继续检查规则，在部分规则时停止
func TestRetentionRepeatsOnlyFullBatches(t *testing.T) {
	type taskKey struct{}
	ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), taskKey{}, "task"), time.Second)
	defer cancel()
	counts := map[string]int{}

	retentionStatements(t, func(actual context.Context, table string, limit int64) (driver.Result, error) {
		if _, bounded := actual.Deadline(); !bounded || actual.Value(taskKey{}) != "task" {
			t.Fatal("maintenance lost its task context or its deadline")
		}
		if limit != 250 {
			t.Fatal("statement ignored the batch size", limit)
		}
		counts[table]++
		if table == "oidc_tokens" && counts[table] <= 3 {
			return driver.RowsAffected(250), nil
		}
		return driver.RowsAffected(249), nil
	})

	if err := applyRetention(ctx, 250); err != nil {
		t.Fatal(err)
	}
	for _, table := range retentionTables() {
		expected := 1
		if table == "oidc_tokens" {
			expected = 4
		}
		if counts[table] != expected {
			t.Fatalf("%s ran %d statements instead of %d", table, counts[table], expected)
		}
	}
}

// TestRetentionStopsNewBatchesAfterTheRuleSlice 验证即使任务持续积压，当前规则也会在时间片结束后让下一条规则执行
func TestRetentionStopsNewBatchesAfterTheRuleSlice(t *testing.T) {
	previous := retentionRuleSlice
	retentionRuleSlice = 30 * time.Millisecond
	defer func() { retentionRuleSlice = previous }()
	counts := map[string]int{}

	retentionStatements(t, func(_ context.Context, table string, _ int64) (driver.Result, error) {
		counts[table]++
		if table == "sessions" {
			time.Sleep(10 * time.Millisecond)
			return driver.RowsAffected(100), nil
		}
		return driver.RowsAffected(0), nil
	})

	if err := applyRetention(context.Background(), 100); err != nil {
		t.Fatal("a backlog larger than the slice was reported as a failure", err)
	}
	if counts["sessions"] < 2 || counts["sessions"] > 6 || counts["audits"] != 1 || counts["delivery_jobs"] != 1 {
		t.Fatal("backlog did not yield to the remaining rules", counts)
	}
}

// TestRetentionFailureDoesNotSkipLaterRules 验证仍有运行的每条规则，并识别失败的表格
func TestRetentionFailureDoesNotSkipLaterRules(t *testing.T) {
	for _, failed := range retentionTables() {
		t.Run(failed, func(t *testing.T) {
			previousLogger := logger.L
			defer func() { logger.L = previousLogger }()
			core, entries := observer.New(zap.ErrorLevel)
			logger.L = zap.New(core)
			var executed []string

			retentionStatements(t, func(_ context.Context, table string, _ int64) (driver.Result, error) {
				executed = append(executed, table)
				if table == failed {
					return nil, io.ErrUnexpectedEOF
				}
				return driver.RowsAffected(0), nil
			})

			// 检查每个规则是否涵盖，并保留原因和表格
			err := applyRetention(context.Background(), 100)
			if !slices.Equal(executed, retentionTables()) {
				t.Fatal("a failed rule skipped later rules", executed)
			}
			detail := apperrors.Describe(err)
			if !errors.Is(err, io.ErrUnexpectedEOF) || !errors.Is(err, apperrors.ErrMaintenanceUnavailable) ||
				!slices.Equal(detail.ResourceIDs, []string{failed}) {
				t.Fatal("maintenance classification or context lost", err)
			}

			// 仅在任务边界处记录一次失败情况
			if entries.Len() != 0 {
				t.Fatal("storage helper logged the failure")
			}
			logRetentionFailure(context.Background(), err)
			if entries.Len() != 1 || entries.All()[0].ContextMap()["resource_id"] != failed {
				t.Fatal("maintenance boundary did not log the failed table once")
			}
		})
	}
}

// TestRetentionTimedOutRuleDoesNotSkipLaterRules 验证一个停滞的语句只会消耗它自己的时间片
func TestRetentionTimedOutRuleDoesNotSkipLaterRules(t *testing.T) {
	previous := retentionStatementTimeout
	retentionStatementTimeout = 40 * time.Millisecond
	defer func() { retentionStatementTimeout = previous }()
	var executed []string

	retentionStatements(t, func(ctx context.Context, table string, _ int64) (driver.Result, error) {
		executed = append(executed, table)
		if table == "sessions" || table == "oidc_requests" {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return driver.RowsAffected(0), nil
	})

	started := time.Now()
	err := applyRetention(context.Background(), 100)
	detail := apperrors.Describe(err)
	if !slices.Equal(executed, retentionTables()) || time.Since(started) > time.Second {
		t.Fatal("a stalled rule blocked or skipped later rules", executed)
	}
	if !errors.Is(err, context.DeadlineExceeded) || !slices.Equal(detail.ResourceIDs, []string{"sessions", "oidc_requests"}) {
		t.Fatal("stalled rules were not reported with their tables", detail)
	}
}

// TestRetentionStopsWhenTheTaskIsCancelled 检查被取消的通行证，不再继续规则，并注明其停止的位置
func TestRetentionStopsWhenTheTaskIsCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var executed []string

	retentionStatements(t, func(_ context.Context, table string, _ int64) (driver.Result, error) {
		executed = append(executed, table)
		if table == "oidc_logout_jobs" {
			cancel()
		}
		return driver.RowsAffected(0), nil
	})

	err := applyRetention(ctx, 100)
	if len(executed) != 4 || !errors.Is(err, context.Canceled) || apperrors.Describe(err).ResourceIDs[0] != "oidc_rp_sessions" {
		t.Fatal("cancelled pass continued or lost its position", executed, err)
	}
}

// TestRetentionReadsEachPass 检查新鲜的批次限制，并在设置无效时停止删除操作
func TestRetentionReadsEachPass(t *testing.T) {
	var stored string
	var reads, statements int
	var limit int64
	engine := testutil.SQLEngine(t, testutil.SQLFixture{
		Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
			reads++
			rows := []string{"value", "revision"}
			if stored == "" {
				return testutil.SQLRows(rows), nil
			}
			return testutil.SQLRows(rows, []driver.Value{stored, int64(1)}), nil
		},
		Exec: func(_ context.Context, _ string, args []driver.NamedValue) (driver.Result, error) {
			statements++
			if args[0].Value != limit {
				t.Fatal("unexpected retention batch", args[0].Value)
			}
			return driver.RowsAffected(0), nil
		},
	})

	// 随着设置的变化，对同一存储进行连续的迭代处理
	ctx := database.WithEngine(t.Context(), engine)
	for _, tc := range []struct {
		settings string
		batch    int64
	}{{"", 5000}, {`{"retention_batch":12000}`, 12000}, {`{"retention_batch":0}`, 0}} {
		stored, limit, reads, statements = tc.settings, tc.batch, 0, 0
		err := cleanRecords(ctx)
		if reads != 1 {
			t.Fatal("expected one settings read per pass", reads)
		}
		if limit == 0 {
			if !errors.Is(err, apperrors.ErrMaintenanceUnavailable) || !errors.Is(err, apperrors.ErrFieldNumberRange) || statements != 0 {
				t.Fatal("invalid settings allowed cleanup", statements, err)
			}
		} else if err != nil || statements != len(retentionRules()) {
			t.Fatal("maintenance pass did not finish", statements, err)
		}
	}
}
