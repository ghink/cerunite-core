package database

import (
	"context"
	"database/sql"
	"time"

	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// WallClockMicros 这是一个与会话时区无关的 PostgreSQL 时钟表达式
const WallClockMicros = "(extract(epoch from clock_timestamp()) * 1000000)::bigint"

var selectWallClock = data.StrConcat("SELECT ", WallClockMicros)

// WallClock 通过调用者的会话或事务读取数据库中的壁钟时间
func WallClock(session *xorm.Session) (time.Time, error) {
	var micros int64
	found, err := session.SQL(selectWallClock).Get(&micros)
	if err != nil {
		return time.Time{}, err
	}
	if !found {
		return time.Time{}, sql.ErrNoRows
	}
	return time.UnixMicro(micros).UTC(), nil
}

// TransactionWallClock 读取调用者 SQL 事务中的数据库壁钟
func TransactionWallClock(ctx context.Context, tx Transaction) (time.Time, error) {
	var micros int64
	if err := tx.QueryRowContext(ctx, selectWallClock).Scan(&micros); err != nil {
		return time.Time{}, err
	}
	return time.UnixMicro(micros).UTC(), nil
}
