package database

import (
	"context"
	"database/sql/driver"
	"io"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// nativeStmt 列出包装预编译语句所需的驱动接口
type nativeStmt interface {
	driver.Stmt
	driver.StmtExecContext
	driver.StmtQueryContext
}

// nativeRows 列出包装结果集所需的驱动接口
type nativeRows interface {
	driver.Rows
	driver.RowsNextResultSet
	driver.RowsColumnTypeScanType
	driver.RowsColumnTypeDatabaseTypeName
	driver.RowsColumnTypeLength
	driver.RowsColumnTypePrecisionScale
}

// classifiedConnector 建立连接，并将驱动错误归入相应的数据库错误类别
type classifiedConnector struct {
	driver.Connector
}

// Classified 返回可对驱动错误进行分类的数据库连接器
func Classified(connector driver.Connector) driver.Connector {
	return classifiedConnector{connector}
}

// Connect 建立可对驱动错误进行分类的连接
func (c classifiedConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)

	if err != nil {
		return nil, classify(err)
	}

	return &classifiedConn{conn}, nil
}

// classifiedConn 将连接操作转发给驱动，并对返回的错误分类
type classifiedConn struct {
	driver.Conn
}

// Prepare 在当前连接上预编译语句
func (c *classifiedConn) Prepare(query string) (driver.Stmt, error) {
	return classifiedStatement(c.Conn.Prepare(query))
}

// PrepareContext 在驱动支持时使用给定上下文预编译语句
func (c *classifiedConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if native, supported := c.Conn.(driver.ConnPrepareContext); supported {
		return classifiedStatement(native.PrepareContext(ctx, query))
	}

	return c.Prepare(query)
}

// Close 关闭连接
func (c *classifiedConn) Close() error { return classify(c.Conn.Close()) }

// Begin 使用默认选项开始事务
func (c *classifiedConn) Begin() (driver.Tx, error) {
	//lint:ignore SA1019 旧版连接需要通过此驱动接口开始事务
	return classifiedTransaction(c.Conn.Begin())
}

// BeginTx 在驱动支持时使用指定选项开始事务
func (c *classifiedConn) BeginTx(ctx context.Context, options driver.TxOptions) (driver.Tx, error) {
	if native, supported := c.Conn.(driver.ConnBeginTx); supported {
		return classifiedTransaction(native.BeginTx(ctx, options))
	}

	if options.ReadOnly || options.Isolation != driver.IsolationLevel(0) {
		return nil, apperrors.WithContext(apperrors.ErrDatabaseFailure, "database.driver.transaction_options")
	}

	return c.Begin()
}

// ExecContext 执行不返回数据行的语句，或通知调用方改用预编译语句
func (c *classifiedConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	native, supported := c.Conn.(driver.ExecerContext)

	if !supported {
		return nil, driver.ErrSkip
	}

	result, err := native.ExecContext(ctx, query, args)
	return result, classify(err, driver.ErrSkip)
}

// QueryContext 执行返回数据行的查询，或通知调用方改用预编译语句
func (c *classifiedConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	native, supported := c.Conn.(driver.QueryerContext)

	if !supported {
		return nil, driver.ErrSkip
	}

	rows, err := native.QueryContext(ctx, query, args)
	return classifiedResult(rows, err, driver.ErrSkip)
}

// Ping 在驱动支持时检查连接是否仍可用
func (c *classifiedConn) Ping(ctx context.Context) error {
	if native, supported := c.Conn.(driver.Pinger); supported {
		return classify(native.Ping(ctx))
	}

	return nil
}

// ResetSession 准备连接以供其他调用方复用
func (c *classifiedConn) ResetSession(ctx context.Context) error {
	if native, supported := c.Conn.(driver.SessionResetter); supported {
		return classify(native.ResetSession(ctx))
	}

	return nil
}

// IsValid 判断连接能否放回连接池
func (c *classifiedConn) IsValid() bool {
	if native, supported := c.Conn.(driver.Validator); supported {
		return native.IsValid()
	}

	return true
}

// CheckNamedValue 通过驱动转换语句参数，或通知调用方采用默认转换方式
func (c *classifiedConn) CheckNamedValue(value *driver.NamedValue) error {
	if native, supported := c.Conn.(driver.NamedValueChecker); supported {
		return classify(native.CheckNamedValue(value), driver.ErrSkip, driver.ErrRemoveArgument)
	}

	return driver.ErrSkip
}

// classifiedStmt 转发预编译语句操作，并对返回的错误分类
type classifiedStmt struct {
	nativeStmt
}

// classifiedStatement 包装支持所需接口的预编译语句，或对预编译错误分类
func classifiedStatement(stmt driver.Stmt, err error) (driver.Stmt, error) {
	if err != nil {
		return nil, classify(err)
	}

	native, supported := stmt.(nativeStmt)

	if !supported {
		return stmt, nil
	}

	return &classifiedStmt{native}, nil
}

// Close 关闭预编译语句
func (s *classifiedStmt) Close() error { return classify(s.nativeStmt.Close()) }

// Exec 在不传入上下文的情况下执行预编译语句
func (s *classifiedStmt) Exec(args []driver.Value) (driver.Result, error) {
	result, err := s.nativeStmt.Exec(args)
	return result, classify(err)
}

// Query 在不传入上下文的情况下执行预编译查询并返回结果集
func (s *classifiedStmt) Query(args []driver.Value) (driver.Rows, error) {
	return classifiedResult(s.nativeStmt.Query(args))
}

// ExecContext 在指定上下文中执行预编译语句
func (s *classifiedStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	result, err := s.nativeStmt.ExecContext(ctx, args)
	return result, classify(err)
}

// QueryContext 在指定上下文中执行预编译查询并返回结果集
func (s *classifiedStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	return classifiedResult(s.nativeStmt.QueryContext(ctx, args))
}

// classifiedTx 转发事务的提交或回滚，并对返回的错误分类
type classifiedTx struct {
	driver.Tx
}

// classifiedTransaction 包装已启动的事务，或对启动事务时的错误分类
func classifiedTransaction(tx driver.Tx, err error) (driver.Tx, error) {
	if err != nil {
		return nil, classify(err)
	}

	return &classifiedTx{tx}, nil
}

// Commit 提交事务
func (t *classifiedTx) Commit() error { return classify(t.Tx.Commit()) }

// Rollback 回滚事务
func (t *classifiedTx) Rollback() error { return classify(t.Tx.Rollback()) }

// classifiedRows 转发结果集遍历操作，并对返回的错误分类
type classifiedRows struct {
	nativeRows
}

// classifiedResult 包装支持所需接口的结果集，或对查询错误分类
func classifiedResult(rows driver.Rows, err error, signals ...error) (driver.Rows, error) {
	if err != nil {
		return nil, classify(err, signals...)
	}

	native, supported := rows.(nativeRows)

	if !supported {
		return rows, nil
	}

	return &classifiedRows{native}, nil
}

// Close 关闭结果集
func (r *classifiedRows) Close() error { return classify(r.nativeRows.Close()) }

// Next 读取下一行，读完时返回标准 EOF
func (r *classifiedRows) Next(dest []driver.Value) error {
	return classify(r.nativeRows.Next(dest), io.EOF)
}

// NextResultSet 切换到下一个结果集，全部读完时返回标准 EOF
func (r *classifiedRows) NextResultSet() error { return classify(r.nativeRows.NextResultSet(), io.EOF) }
