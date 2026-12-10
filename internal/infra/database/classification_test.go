package database

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/lib/pq"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/testutil/testenv"
	"go.gh.ink/toolbox/data"
)

// TestDriverFailuresAreClassifiedByCause 验证可用性故障与被拒绝的操作是否有所不同
func TestDriverFailuresAreClassifiedByCause(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cause error
		want  *apperrors.Fault
	}{
		{"connection lost", &pq.Error{Code: "08006"}, apperrors.ErrDatabaseUnavailable},
		{"serialisation failure", &pq.Error{Code: "40001"}, apperrors.ErrDatabaseUnavailable},
		{"deadlock", &pq.Error{Code: "40P01"}, apperrors.ErrDatabaseUnavailable},
		{"too many connections", &pq.Error{Code: "53300"}, apperrors.ErrDatabaseUnavailable},
		{"statement cancelled", &pq.Error{Code: "57014"}, apperrors.ErrDatabaseUnavailable},
		{"lock not available", &pq.Error{Code: "55P03"}, apperrors.ErrDatabaseUnavailable},
		{"unique violation", &pq.Error{Code: "23505"}, apperrors.ErrDatabaseFailure},
		{"check violation", &pq.Error{Code: "23514"}, apperrors.ErrDatabaseFailure},

		{"undefined column", &pq.Error{Code: "42703"}, apperrors.ErrDatabaseFailure},
		{"raised exception", &pq.Error{Code: "P0001"}, apperrors.ErrDatabaseFailure},
		{"bad connection", driver.ErrBadConn, apperrors.ErrDatabaseUnavailable},
		{"cancelled context", context.Canceled, apperrors.ErrDatabaseUnavailable},
		{"deadline", context.DeadlineExceeded, apperrors.ErrDatabaseUnavailable},
		{"network failure", &net.OpError{Op: "dial", Err: os.ErrDeadlineExceeded}, apperrors.ErrDatabaseUnavailable},
		{"connection ended during query", apperrors.WithContext(io.EOF, "driver.read"), apperrors.ErrDatabaseUnavailable},
		{"interrupted stream", io.ErrUnexpectedEOF, apperrors.ErrDatabaseUnavailable},
		{"driver misuse", errors.New("private driver detail"), apperrors.ErrDatabaseFailure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := classify(tc.cause)

			if !errors.Is(err, tc.want) || !errors.Is(err, tc.cause) || err.Error() != tc.want.Error() {
				t.Fatalf("classified as %v", err)
			}
		})
	}
}

// signalConn 返回从可选连接操作中配置的结果
type signalConn struct {
	driver.Conn
	outcome error
}

// CheckNamedValue 返回配置的参数处理信号
func (c *signalConn) CheckNamedValue(*driver.NamedValue) error { return c.outcome }

// ExecContext 返回配置的执行结果
func (c *signalConn) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	return nil, c.outcome
}

// QueryContext 返回配置好的查询结果
func (c *signalConn) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	return nil, c.outcome
}

// signalRows 在获取结果集时返回配置的结果
type signalRows struct {
	nativeRows
	outcome error
}

// Next 返回配置的行结果
func (r *signalRows) Next([]driver.Value) error { return r.outcome }

// NextResultSet 返回配置的结果集结果
func (r *signalRows) NextResultSet() error { return r.outcome }

// TestDriverSignalsAndClassifiedFailuresPassThrough 核对返回给 database/sql 的控制信号是否为标准库要求的原始值
func TestDriverSignalsAndClassifiedFailuresPassThrough(t *testing.T) {
	source, stream := new(signalConn), new(signalRows)
	conn := &classifiedConn{source}
	rows := &classifiedRows{stream}
	check := func() error { return conn.CheckNamedValue(new(driver.NamedValue)) }

	for _, tc := range []struct {
		name   string
		signal error
		call   func() error
	}{
		{"check argument", driver.ErrSkip, check},
		{"remove argument", driver.ErrRemoveArgument, check},
		{"execute", driver.ErrSkip, func() error { _, err := conn.ExecContext(t.Context(), "", nil); return err }},
		{"query", driver.ErrSkip, func() error { _, err := conn.QueryContext(t.Context(), "", nil); return err }},
		{"row", io.EOF, func() error { return rows.Next(nil) }},
		{"result set", io.EOF, rows.NextResultSet},
	} {
		// 标准库通过身份比较这些返回值
		for _, input := range []error{tc.signal, apperrors.WithContext(tc.signal, "driver.signal")} {
			source.outcome, stream.outcome = input, input
			if got := tc.call(); got != tc.signal {
				t.Errorf("%s returned %T, want the original signal", tc.name, got)
			}
		}
	}

	for _, cause := range []error{&net.OpError{Op: "read", Err: io.EOF}, errors.Join(io.EOF, driver.ErrBadConn), io.ErrUnexpectedEOF} {
		stream.outcome = cause
		if err := rows.Next(nil); !errors.Is(err, apperrors.ErrDatabaseUnavailable) || !errors.Is(err, cause) {
			t.Errorf("row read discarded a connection failure of type %T", cause)
		}
	}
	classified := apperrors.WithCause(apperrors.ErrPolicyUnavailable, io.EOF)
	if classify(nil) != nil || classify(classified, io.EOF) != classified {
		t.Fatal("the driver replaced a successful outcome or an existing application fault")
	}
}

// classificationEngine 通过加密的连接器打开一个隔离的数据库模式
func classificationEngine(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("CERUNITE_TEST_POSTGRES")

	if dsn == "" {
		testenv.Unavailable(t, "set CERUNITE_TEST_POSTGRES")
	}

	schema := data.StrConcat("classification_", security.UID())
	uri, err := url.Parse(dsn)

	if err != nil {
		t.Fatal(err)
	}

	query := uri.Query()
	query.Set("search_path", schema)
	uri.RawQuery = query.Encode()
	engine, err := Open(uri.String())

	if err != nil {
		t.Fatal(err)
	}

	pool := engine.DB().DB
	t.Cleanup(func() {
		_, _ = pool.Exec(data.StrConcat("DROP SCHEMA IF EXISTS ", schema, " CASCADE"))
		_ = engine.Close()
	})

	if _, err = pool.Exec(data.StrConcat("CREATE SCHEMA ", schema, "; CREATE TABLE item(id int PRIMARY KEY, label text NOT NULL)")); err != nil {
		t.Fatal(err)
	}

	return pool
}

// TestPostgreSQLFailuresArriveClassified 验证真实的驱动程序故障，并将其类型化的原因保存在数据库故障之后
func TestPostgreSQLFailuresArriveClassified(t *testing.T) {
	pool := classificationEngine(t)

	if _, err := pool.Exec("INSERT INTO item(id,label) VALUES(1,'first')"); err != nil {
		t.Fatal(err)
	}

	// 违反约束意味着一个被拒绝的操作，但该操作的约束仍然可供调用者使用
	_, err := pool.Exec("INSERT INTO item(id,label) VALUES(1,'again')")
	var rejected *pq.Error

	if !errors.Is(err, apperrors.ErrDatabaseFailure) || !errors.As(err, &rejected) || rejected.Code != "23505" {
		t.Fatal("unique violation lost its classification or cause", err)
	}

	// 如果没有数据库错误，那么缺失的行仍然被视为标准的哨兵错误
	var label string
	err = pool.QueryRow("SELECT label FROM item WHERE id=2").Scan(&label)

	if !errors.Is(err, sql.ErrNoRows) || apperrors.Known(err) {
		t.Fatal("missing row was classified as a failure", err)
	}

	// 取消的声明表示可用性失败
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err = pool.ExecContext(ctx, "SELECT pg_sleep(5)")

	if !errors.Is(err, apperrors.ErrDatabaseUnavailable) {
		t.Fatal("cancelled statement was not classified as unavailable", err)
	}
}

// TestPostgreSQLTransactionsAndRowsStayUsable 验证包装后的事务、预编译语句和结果集是否像以前一样表现
func TestPostgreSQLTransactionsAndRowsStayUsable(t *testing.T) {
	pool := classificationEngine(t)
	tx, err := pool.BeginTx(context.Background(), &sql.TxOptions{Isolation: sql.LevelSerializable})

	if err != nil {
		t.Fatal(err)
	}

	stmt, err := tx.Prepare("INSERT INTO item(id,label) VALUES($1,$2)")

	if err != nil {
		t.Fatal(err)
	}

	for id, label := range []string{"zero", "one", "two"} {
		if _, err = stmt.Exec(id, label); err != nil {
			t.Fatal(err)
		}
	}

	if err = stmt.Close(); err != nil {
		t.Fatal(err)
	}

	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}

	// 将结果集遍历到末尾，并通过包装器读取列元数据
	rows, err := pool.Query("SELECT id,label FROM item ORDER BY id")

	if err != nil {
		t.Fatal(err)
	}

	defer rows.Close()
	types, err := rows.ColumnTypes()
	count := 0

	for rows.Next() {
		count++
	}

	if err != nil || len(types) != 2 || types[1].DatabaseTypeName() != "TEXT" || count != 3 || rows.Err() != nil {
		t.Fatal("wrapped result set lost rows or metadata", err, count, rows.Err())
	}
}
