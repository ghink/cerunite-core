package cron

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"slices"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/testutil/testenv"

	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// retentionEngine 准备一个独立的迁移数据库以进行维护检查
func retentionEngine(t *testing.T) *xorm.Engine {
	t.Helper()
	dsn := os.Getenv("CERUNITE_TEST_POSTGRES")
	if dsn == "" {
		testenv.Unavailable(t, "set CERUNITE_TEST_POSTGRES for retention integration tests")
	}
	admin, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	schema := data.StrConcat("retention_", security.UID())
	if _, err = admin.Exec(data.StrConcat("CREATE SCHEMA ", schema)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Exec(data.StrConcat("DROP SCHEMA ", schema, " CASCADE")); admin.Close() })

	// 打开一个绑定到隔离模式的引擎，并对其进行迁移
	uri, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	query := uri.Query()
	query.Set("search_path", schema)
	uri.RawQuery = query.Encode()
	engine, err := database.Open(uri.String())
	if err != nil {
		t.Fatal(err)
	}
	previous := database.E
	database.E = engine
	t.Cleanup(func() { database.E = previous; engine.Close() })
	if err = database.Migrate(engine); err != nil {
		t.Fatal(err)
	}
	return engine
}

// retentionFixture 插入已完成且待处理的生命周期记录，以进行验证
func retentionFixture(t *testing.T, engine *xorm.Engine) {
	t.Helper()
	uid, client := security.UID(), security.Token()
	statements := []struct {
		query string
		args  []any
	}{
		{"INSERT INTO users(id,uid,email) VALUES(?,?,'retention@example.test')", []any{security.UUID(), uid}},
		{"INSERT INTO oidc_clients(id,name,kind,redirects,logout_redirects) VALUES(?,'Retention fixture','public','[]','[]')", []any{client}},
		{"INSERT INTO oidc_family_revocations(family,completed_at) VALUES('pending',NULL),('unused',now()),('live',now())", nil},
		{data.StrConcat(
			"INSERT INTO oidc_tokens(id,subject,client_id,family,data,expires_at,session_id) ",
			"VALUES('fixture',?,?,'live','{}',now()+interval '1 hour',?)",
		), []any{uid, client, security.Token()}},
		{data.StrConcat(
			"INSERT INTO delivery_jobs(kind,event_id,payload,state,updated_at) VALUES",
			"('email','old','{}','delivered',now()-interval '14 days'),('email','recent','{}','delivered',now()),",
			"('email','pending','{}','pending',now()-interval '14 days')",
		), nil},
	}

	for _, statement := range statements {
		if _, err := engine.Exec(append([]any{statement.query}, statement.args...)...); err != nil {
			t.Fatal(err)
		}
	}
}

// retentionCount 返回由测试数据查询选中的单个整数
func retentionCount(t *testing.T, engine *xorm.Engine, query string) int {
	t.Helper()
	var count int
	if err := engine.DB().DB.QueryRow(query).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

// TestRetentionSkipsDeliveryBeingRetried 在收集另一个已过期的投递时，保留并发重试功能
func TestRetentionSkipsDeliveryBeingRetried(t *testing.T) {
	engine := retentionEngine(t)
	db := engine.DB().DB
	_, err := db.Exec(`INSERT INTO delivery_jobs(kind,event_id,payload,state,updated_at)
		VALUES ('email','retry','{}','failed',now()-interval '31 days'), ('email','expired','{}','failed',now()-interval '31 days')`)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec("UPDATE delivery_jobs SET state='pending',updated_at=now() WHERE event_id='retry'"); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, rule := range retentionRules() {
		if rule.table == "delivery_jobs" {
			if err := cleanRule(ctx, rule, 1); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if retentionCount(t, engine, "SELECT count(*) FROM delivery_jobs WHERE event_id='retry' AND state='pending'") != 1 ||
		retentionCount(t, engine, "SELECT count(*) FROM delivery_jobs WHERE event_id='expired'") != 0 {
		t.Fatal("retention lost the retried delivery or retained the expired one")
	}
}

// TestRetentionPreservesPendingFamilies 验证真实的 SQL 保留和撤销标记生命周期
func TestRetentionPreservesPendingFamilies(t *testing.T) {
	engine := retentionEngine(t)
	retentionFixture(t, engine)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := cleanRecords(ctx); err != nil {
		t.Fatal(err)
	}

	// 检查实时记录是否仍然存在，并移除未引用的已完成记录
	if markers := retentionCount(t, engine, "SELECT count(*) FROM oidc_family_revocations WHERE family IN ('pending','live')"); markers != 2 {
		t.Fatal("maintenance removed a pending or still referenced marker", markers)
	}
	if deliveries := retentionCount(t, engine, "SELECT count(*) FROM delivery_jobs WHERE event_id IN ('pending','recent')"); deliveries != 2 {
		t.Fatal("maintenance removed live delivery records", deliveries)
	}
	completed := "SELECT (SELECT count(*) FROM oidc_family_revocations WHERE family='unused')+(SELECT count(*) FROM delivery_jobs WHERE event_id='old')"
	if retentionCount(t, engine, completed) != 0 {
		t.Fatal("maintenance retained completed unreferenced records")
	}

	// 检查标记在过期后是否跟随最后一个令牌结束
	if _, err := engine.Exec("UPDATE oidc_tokens SET expires_at=now()-interval '1 hour' WHERE id='fixture'"); err != nil {
		t.Fatal(err)
	}
	if err := cleanRecords(ctx); err != nil {
		t.Fatal(err)
	}
	if markers := retentionCount(t, engine, "SELECT count(*) FROM oidc_family_revocations"); markers != 1 {
		t.Fatal("maintenance failed to remove a completed marker after token expiry", markers)
	}
}

// TestRetentionClearsABacklogLargerThanOneBatch 验证一次即可重复批次处理，只要有一条规则失败，其余规则则保持不变
func TestRetentionClearsABacklogLargerThanOneBatch(t *testing.T) {
	engine := retentionEngine(t)
	backlog := "INSERT INTO auth_link_requests(payload,expires_at) SELECT 'expired-'||n,now()-interval '1 minute' FROM generate_series(1,5600) n"
	live := "INSERT INTO auth_link_requests(payload,expires_at) VALUES('live',now()+interval '1 hour')"
	old := data.StrConcat(
		"INSERT INTO delivery_jobs(kind,event_id,payload,state,updated_at) ",
		"SELECT 'email','old-'||n,'{}','failed',now()-interval '31 days' FROM generate_series(1,700) n",
	)
	for _, statement := range []string{backlog, live, old} {
		if _, err := engine.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}

	// 在列表中违反了一条规则
	if _, err := engine.Exec("ALTER TABLE sessions RENAME COLUMN expires_at TO expires_at_renamed"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	err := applyRetention(ctx, 500)
	detail := apperrors.Describe(err)
	if !errors.Is(err, apperrors.ErrMaintenanceUnavailable) || !slices.Equal(detail.ResourceIDs, []string{"sessions"}) {
		t.Fatal("broken rule was not reported with its table", detail)
	}

	// 在规则完全取消之前，先检查积压任务
	if remaining := retentionCount(t, engine, "SELECT count(*) FROM auth_link_requests"); remaining != 1 {
		t.Fatal("expired backlog larger than one batch survived the pass", remaining)
	}
	if remaining := retentionCount(t, engine, "SELECT count(*) FROM delivery_jobs"); remaining != 0 {
		t.Fatal("a failed rule skipped delivery retention", remaining)
	}
}
