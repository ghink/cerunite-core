// Package testutil 提供隔离的基础设施和集成测试数据
package testutil

import (
	"database/sql"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/testutil/testenv"

	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// PostgreSQL 在明确配置的测试数据库中创建一个隔离的模式
func PostgreSQL(t *testing.T) *xorm.Engine {
	t.Helper()
	dsn := os.Getenv("CERUNITE_TEST_POSTGRES")
	if dsn == "" {
		testenv.Unavailable(t, "set CERUNITE_TEST_POSTGRES for PostgreSQL integration tests")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	// 创建一个临时模式并注册其清理操作
	schema := data.StrConcat("cerunite_boundary_", security.UID())
	if _, err = db.Exec(data.StrConcat("CREATE SCHEMA ", schema)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec(data.StrConcat("DROP SCHEMA ", schema, " CASCADE")); err != nil {
			t.Error(err)
		}
	})

	// 通过特定于模式的引擎进行迁移
	address, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	query := address.Query()
	for key := range query {
		if strings.EqualFold(key, "timezone") {
			query.Del(key)
		}
	}
	query.Set("timezone", "UTC")
	query.Set("search_path", schema)
	query.Set("application_name", schema)
	address.RawQuery = query.Encode()

	// 确保 ORM 时间戳转换与池中的每一条连接保持一致
	engine, err := database.Open(address.String())
	if err != nil {
		t.Fatal(err)
	}
	engine.SetTZDatabase(time.UTC)
	engine.SetTZLocation(time.UTC)
	t.Cleanup(func() { engine.Close() })
	if err := database.Migrate(engine); err != nil {
		t.Fatal(err)
	}
	return engine
}

// UsePostgreSQL 为共享应用引擎的服务安装一个独立的模式
func UsePostgreSQL(t *testing.T) *xorm.Engine {
	t.Helper()
	engine := PostgreSQL(t)
	previous := database.E
	database.E = engine
	t.Cleanup(func() { database.E = previous })
	return engine
}
