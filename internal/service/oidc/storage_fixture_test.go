package oidc

import (
	"context"
	"database/sql"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/testutil/testenv"

	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// issuanceFixture 持有共享的签发方和已观察的数据库连接
type issuanceFixture struct {
	engine  *xorm.Engine
	admin   *sql.DB
	schema  string
	storage *Storage
	ctx     context.Context
}

// newIssuanceFixture 准备签发方配置和独立的授权数据库
func newIssuanceFixture(t *testing.T) *issuanceFixture {
	t.Helper()
	engine, admin, schema := issuanceDatabase(t)
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	configData := data.StrConcat(
		"development: true\nurls:\n  api: http://localhost:8080\n  account: http://localhost:3000\n",
		"security:\n  encryption_key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
		"  signing_key_file: fixture.pem\n  rp_id: localhost\n",
	)
	if err := os.WriteFile(configPath, []byte(configData), 0600); err != nil {
		t.Fatal(err)
	}
	if err := config.Load(configPath, nil); err != nil {
		t.Fatal(err)
	}
	return &issuanceFixture{engine: engine, admin: admin, schema: schema, storage: new(Storage), ctx: context.Background()}
}

// issuanceDatabase 开启一个具有可观察并发连接的隔离模式
func issuanceDatabase(t *testing.T) (*xorm.Engine, *sql.DB, string) {
	t.Helper()
	dsn := os.Getenv("CERUNITE_TEST_POSTGRES")
	if dsn == "" {
		testenv.Unavailable(t, "set CERUNITE_TEST_POSTGRES for PostgreSQL integration tests")
	}
	admin, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close() })

	// 在指定的数据库模式和可观察的应用程序中隔离并发查询
	schema := data.StrConcat("cerunite_oidc_", security.UID())
	if _, err := admin.Exec(data.StrConcat("CREATE SCHEMA ", schema)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(data.StrConcat("DROP SCHEMA ", schema, " CASCADE")); err != nil {
			t.Error(err)
		}
	})

	separator := "?"
	if strings.Contains(dsn, "?") {
		separator = "&"
	}
	engine, err := database.Open(data.StrConcat(dsn, separator, "search_path=", schema, "&timezone=UTC&application_name=", url.QueryEscape(schema)))
	if err != nil {
		t.Fatal(err)
	}

	engine.SetMaxOpenConns(10)
	engine.SetTZDatabase(time.UTC)
	engine.SetTZLocation(time.UTC)
	t.Cleanup(func() { engine.Close() })
	database.E = engine
	t.Cleanup(func() { database.E = nil })
	if err := database.Migrate(engine); err != nil {
		t.Fatal(err)
	}
	return engine, admin, schema
}
