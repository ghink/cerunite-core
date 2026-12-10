package database

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"embed"
	"errors"
	"io/fs"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	"xorm.io/builder"
	"xorm.io/xorm"
)

//go:embed migrations/*.sql
var migrations embed.FS

// migrationTimeout 为单次迁移设置独立的超时上限
const migrationTimeout = 2 * time.Minute

// Migrate 串行执行尚未应用的数据库迁移，每个迁移使用独立事务
func Migrate(engine *xorm.Engine) (failure error) {
	if engine == nil {
		return apperrors.ErrDatabaseNotInitialised
	}
	ctx, cancel := context.WithTimeout(context.Background(), migrationTimeout)
	defer cancel()

	// 获取咨询锁和执行所有迁移必须使用同一个数据库连接
	conn, err := engine.DB().Conn(ctx)
	if err != nil {
		return migrationFailure("database.migration.connection", err)
	}
	defer conn.Close()
	if err := lockMigrations(ctx, conn); err != nil {
		discardMigrationConnection(conn)
		return migrationFailure("database.migration.lock", err)
	}
	defer func() {
		if err := unlockMigrations(conn); err != nil {
			failure = migrationFailure("database.migration.unlock", errors.Join(failure, err))
		}
	}()
	return applyPendingMigrations(ctx, conn)
}

// lockMigrations 在启动期限内获取连接级咨询锁
func lockMigrations(ctx context.Context, conn *sql.Conn) error {
	return TransactSQL(ctx, conn, nil, func(tx Transaction) error {
		// 等待咨询锁时沿用启动期限
		if _, err := tx.ExecContext(ctx, "SET LOCAL lock_timeout=0; SET LOCAL statement_timeout=0"); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "SELECT pg_advisory_lock(684039821065)")
		return err
	})
}

// unlockMigrations 释放咨询锁，释放失败则丢弃对应的数据库连接
func unlockMigrations(conn *sql.Conn) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var unlocked bool
	err := conn.QueryRowContext(ctx, "SELECT pg_advisory_unlock(684039821065)").Scan(&unlocked)
	if err != nil || !unlocked {
		discardMigrationConnection(conn)
		if err == nil {
			err = apperrors.ErrDatabaseMigration
		}
	}
	return err
}

// discardMigrationConnection 将锁状态无法确认的数据库会话标为不可复用
func discardMigrationConnection(conn *sql.Conn) {
	_ = conn.Raw(func(any) error { return driver.ErrBadConn })
}

// migrationFailure 为数据库错误分类，同时保留出错操作和驱动返回的原因
func migrationFailure(operation string, err error) error {
	return apperrors.WithContext(apperrors.WithCause(apperrors.ErrDatabaseMigration, err), operation)
}

// applyPendingMigrations 按文件名顺序执行迁移并跳过已记录的版本
func applyPendingMigrations(ctx context.Context, conn *sql.Conn) error {
	const tracking = "CREATE TABLE IF NOT EXISTS schema_migrations (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())"
	if _, err := conn.ExecContext(ctx, tracking); err != nil {
		return migrationFailure("database.migration.catalogue", err)
	}

	files, applied, err := migrationVersions(ctx, conn)
	if err != nil {
		return err
	}
	// 新库从初始结构开始，已有数据库跳过已提交的版本
	for _, filename := range files {
		version := strings.TrimPrefix(filename, "migrations/")
		if applied[version] {
			continue
		}

		if err := applyMigration(conn, filename, version); err != nil {
			return apperrors.WithResourceID(migrationFailure("database.migration.apply", err), version)
		}
	}
	return nil
}

// RequireCurrentSchema 确保管理员操作仅在预期的数据库模式上运行
func RequireCurrentSchema(engine *xorm.Engine) error {
	if engine == nil {
		return apperrors.ErrDatabaseNotInitialised
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := engine.DB().Conn(ctx)
	if err != nil {
		return migrationFailure("database.migration.connection", err)
	}
	defer conn.Close()

	var exists bool
	if err := conn.QueryRowContext(ctx, "SELECT to_regclass('schema_migrations') IS NOT NULL").Scan(&exists); err != nil {
		return migrationFailure("database.migration.catalogue", err)
	}
	if !exists {
		return apperrors.ErrDatabaseSchemaUpgradeRequired
	}
	files, applied, err := migrationVersions(ctx, conn)
	if err != nil {
		return err
	}

	// 逐项读取本地迁移和数据库版本记录，缺少迁移时停止启动
	if len(files) != len(applied) {
		return apperrors.ErrDatabaseSchemaUpgradeRequired
	}
	return nil
}

// migrationVersions 将数据库记录的版本与后端内嵌的迁移逐一核对
func migrationVersions(ctx context.Context, conn *sql.Conn) ([]string, map[string]bool, error) {
	files, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return nil, nil, migrationFailure("database.migration.files", err)
	}
	known := make(map[string]bool, len(files))
	for _, filename := range files {
		known[strings.TrimPrefix(filename, "migrations/")] = true
	}

	// 将数据库记录的版本与程序内嵌的迁移文件对照
	rows, err := conn.QueryContext(ctx, "SELECT version FROM schema_migrations")
	if err != nil {
		return nil, nil, migrationFailure("database.migration.catalogue", err)
	}
	defer rows.Close()

	applied := make(map[string]bool, len(files))
	for rows.Next() {
		var version string
		if err := rows.Scan(&version); err != nil {
			return nil, nil, migrationFailure("database.migration.catalogue", err)
		}
		if !known[version] {
			return nil, nil, apperrors.WithResourceID(apperrors.ErrDatabaseSchemaVersionUnknown, version)
		}
		applied[version] = true
	}
	if err := rows.Err(); err != nil {
		return nil, nil, migrationFailure("database.migration.catalogue", err)
	}
	return files, applied, nil
}

// applyMigration 在同一事务中修改数据库模式并记录对应版本
func applyMigration(conn *sql.Conn, filename, version string) error {
	ctx, cancel := context.WithTimeout(context.Background(), migrationTimeout)
	defer cancel()

	body, err := migrations.ReadFile(filename)
	if err != nil {
		return err
	}
	return TransactSQL(ctx, conn, nil, func(tx Transaction) error {
		// 迁移使用专用超时时间，独立于请求的语句超时设置
		if _, err := tx.ExecContext(ctx, "SET LOCAL statement_timeout=0"); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, string(body)); err != nil {
			return err
		}
		_, err := ExecBuilder(ctx, tx, builder.Postgres().Insert(builder.Eq{"version": version}).Into("schema_migrations"))
		return err
	})
}
