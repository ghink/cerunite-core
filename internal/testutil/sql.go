package testutil

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"io"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"

	"xorm.io/xorm"
	"xorm.io/xorm/core"
)

// SQLFixture 为存储库和处理器的测试提供确定性的数据库操作
type SQLFixture struct {
	// Query 返回 测试数据 查询预期的行数
	Query func(context.Context, string, []driver.NamedValue) (driver.Rows, error)
	// Exec 返回测试数据语句的预期结果
	Exec func(context.Context, string, []driver.NamedValue) (driver.Result, error)
	// Commit 执行测试数据事务后返回预期的结果
	Commit func() error
}

type sqlConnector struct {
	t       *testing.T
	fixture SQLFixture
}
type sqlDriver struct{ connector *sqlConnector }
type sqlConnection struct{ connector *sqlConnector }
type sqlTransaction struct{ connector *sqlConnector }
type sqlRows struct {
	columns []string
	values  [][]driver.Value
}

// SQLEngine 创建一个由隔离测试数据支持的、支持 PostgreSQL 方言的引擎
func SQLEngine(t *testing.T, fixture SQLFixture) *xorm.Engine {
	t.Helper()
	db := sql.OpenDB(database.Classified(&sqlConnector{t: t, fixture: fixture}))
	engine, err := xorm.NewEngineWithDB("postgres", "postgres://localhost/fixture?sslmode=disable", core.FromDB(db))
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { engine.Close() })
	return engine
}

// SQLRows 为数据库测试数据返回一个确定的结果集
func SQLRows(columns []string, values ...[]driver.Value) driver.Rows {
	return &sqlRows{columns: columns, values: values}
}

// Connect 打开测试数据库连接
func (c *sqlConnector) Connect(context.Context) (driver.Conn, error) {
	return &sqlConnection{connector: c}, nil
}

// Driver 返回测试数据驱动程序
func (c *sqlConnector) Driver() driver.Driver { return &sqlDriver{connector: c} }

// Open 打开测试数据库连接
func (d *sqlDriver) Open(string) (driver.Conn, error) {
	return d.connector.Connect(context.Background())
}

// Prepare 将测试数据操作委托给上下文接口
func (c *sqlConnection) Prepare(string) (driver.Stmt, error) { return nil, driver.ErrSkip }

// Close 关闭测试数据库连接
func (c *sqlConnection) Close() error { return nil }

// Begin 启动测试数据事务
func (c *sqlConnection) Begin() (driver.Tx, error) {
	return &sqlTransaction{connector: c.connector}, nil
}

// QueryContext 返回配置的测试数据查询结果
func (c *sqlConnection) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if c.connector.fixture.Query == nil {
		c.connector.t.Errorf("unexpected query: %s", query)
		return nil, driver.ErrSkip
	}
	return c.connector.fixture.Query(ctx, query, args)
}

// ExecContext 返回配置的测试数据执行结果
func (c *sqlConnection) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if c.connector.fixture.Exec == nil {
		c.connector.t.Errorf("unexpected statement: %s", query)
		return nil, driver.ErrSkip
	}
	return c.connector.fixture.Exec(ctx, query, args)
}

// Commit 完成测试数据的事务处理
func (tx *sqlTransaction) Commit() error {
	if tx.connector.fixture.Commit != nil {
		return tx.connector.fixture.Commit()
	}
	return nil
}

// Rollback 回滚测试数据事务
func (tx *sqlTransaction) Rollback() error { return nil }

// Columns 返回测试数据列名
func (r *sqlRows) Columns() []string { return r.columns }

// Close 关闭测试数据结果集
func (r *sqlRows) Close() error { return nil }

// Next 返回下一个测试数据行
func (r *sqlRows) Next(dest []driver.Value) error {
	if len(r.values) == 0 {
		return io.EOF
	}
	copy(dest, r.values[0])
	r.values = r.values[1:]
	return nil
}
