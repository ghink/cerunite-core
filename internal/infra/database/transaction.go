package database

import (
	"context"
	"database/sql"

	"xorm.io/builder"
	"xorm.io/xorm"
)

// RowQuerier 通过调用方持有的连接或事务查询一行
type RowQuerier interface {
	// QueryRowContext 在请求的截止时间内读取一行
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// Transaction 使用调用者拥有的事务执行 PostgreSQL 语句
type Transaction interface {
	RowQuerier
	// ExecContext 在调用者的事务中执行一条语句
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	// QueryContext 读取行而不转移事务所有权
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

// ExecBuilder 在调用方的 PostgreSQL 事务中执行构建器生成的 SQL 和绑定参数
func ExecBuilder(ctx context.Context, tx Transaction, statement *builder.Builder) (sql.Result, error) {
	query, args, err := statement.ToSQL()
	if err != nil {
		return nil, err
	}
	return tx.ExecContext(ctx, query, args...)
}

// ScanBuilder 执行单行查询，将结果或 sql.ErrNoRows 返回给调用方
func ScanBuilder(ctx context.Context, db RowQuerier, statement *builder.Builder, dest ...any) error {
	query, args, err := statement.ToSQL()
	if err != nil {
		return err
	}
	return db.QueryRowContext(ctx, query, args...).Scan(dest...)
}

// TransactionOf 在不转移活跃 ORM 事务的所有权的情况下执行 SQL 操作
func TransactionOf(session *xorm.Session) Transaction {
	return session.Tx().Tx
}

// Transact 在数据库会话中执行操作，并在失败时回滚
func Transact(ctx context.Context, engine *xorm.Engine, work func(*xorm.Session) error) error {
	return WithSessionTransaction(ctx, engine, func(tx *xorm.Session) (bool, error) {
		return true, work(tx)
	})
}

// Inspect 执行一个受锁保护的读取操作，并在不提交的情况下释放锁
func Inspect(ctx context.Context, engine *xorm.Engine, work func(*xorm.Session) error) error {
	return WithSessionTransaction(ctx, engine, func(tx *xorm.Session) (bool, error) {
		return false, work(tx)
	})
}

// InspectSnapshot 读取一个只读的 PostgreSQL 快照中的所有语句
func InspectSnapshot(ctx context.Context, engine *xorm.Engine, read func(*xorm.Session) error) error {
	tx := engine.NewSession().Context(ctx)
	defer tx.Close()
	if err := tx.BeginTx(&sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true}); err != nil {
		return err
	}
	defer tx.Rollback()
	return read(tx)
}

// WithSessionTransaction 仅在回调请求提交时，才执行 ORM 操作
func WithSessionTransaction(ctx context.Context, engine *xorm.Engine, work func(*xorm.Session) (bool, error)) error {
	tx := engine.NewSession().Context(ctx)
	defer tx.Close()
	if err := tx.Begin(); err != nil {
		return err
	}
	defer tx.Rollback()
	commit, err := work(tx)
	if err != nil || !commit {
		return err
	}
	return tx.Commit()
}

// sqlBeginner 在池或已预留的连接上启动事务
type sqlBeginner interface {
	// BeginTx 以提供的截止日期和隔离级别开始事务处理
	BeginTx(context.Context, *sql.TxOptions) (*sql.Tx, error)
}

// TransactSQL 在请求的隔离级别下提交 PostgreSQL 工作
func TransactSQL(ctx context.Context, connection sqlBeginner, options *sql.TxOptions, work func(Transaction) error) error {
	return WithSQLTransaction(ctx, connection, options, func(tx Transaction) (bool, error) {
		return true, work(tx)
	})
}

// WithSQLTransaction 仅在操作返回肯定决策时执行
func WithSQLTransaction(ctx context.Context, connection sqlBeginner, options *sql.TxOptions, work func(Transaction) (bool, error)) error {
	tx, err := connection.BeginTx(ctx, options)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	commit, err := work(tx)
	if err != nil || !commit {
		return err
	}
	return tx.Commit()
}
