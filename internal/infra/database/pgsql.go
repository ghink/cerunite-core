// Package database 管理 PostgreSQL 连接池、事务和迁移
package database

// cspell:ignore sslrootcert

import (
	"context"
	"database/sql"
	"net"
	"net/url"
	"strconv"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	"go.uber.org/zap"

	"github.com/lib/pq"
	"go.gh.ink/json"
	"go.gh.ink/toolbox/data"
	"go.gh.ink/xormzap"
	"xorm.io/xorm"
	"xorm.io/xorm/core"
)

// E 持有配置好的数据库连接池
var E *xorm.Engine

// Init 打开并配置 PostgreSQL 连接池
func Init() error {
	engine, err := Connect(context.Background(), config.Get().Database)
	if err == nil {
		E = engine
	}
	return err
}

// Connect 为提供的部署设置开启一个独立的资源池
func Connect(ctx context.Context, cfg config.DatabaseConfig) (*xorm.Engine, error) {
	xorm.SetDefaultJSONHandler(JSON{})
	engine, err := Open(dataSource(cfg))

	if err != nil {
		return nil, err
	}

	// SQL 语句可能包含个人数据、密码哈希值和秘密信息
	engine.SetLogger(xormzap.Logger(zap.NewNop()))
	engine.ShowSQL(false)
	engine.SetMaxOpenConns(cfg.MaxOpen)
	engine.SetMaxIdleConns(cfg.MaxIdle)
	engine.SetConnMaxLifetime(30 * time.Minute)
	engine.SetTZDatabase(time.UTC)
	engine.SetTZLocation(time.UTC)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	if err := engine.DB().PingContext(ctx); err != nil {
		_ = engine.Close()
		return nil, apperrors.WithContext(err, "database.ping")
	}

	return engine, nil
}

// Open 为 PostgreSQL 数据源创建一个引擎，将驱动程序失败归类为数据库错误
func Open(dsn string) (*xorm.Engine, error) {
	connector, err := pq.NewConnector(dsn)

	if err != nil {
		return nil, apperrors.WithContext(apperrors.WithCause(apperrors.ErrDatabaseFailure, err), "database.connector")
	}

	pool := sql.OpenDB(Classified(connector))
	engine, err := xorm.NewEngineWithDB("postgres", dsn, core.FromDB(pool))

	if err != nil {
		_ = pool.Close()
		return nil, apperrors.WithContext(apperrors.WithCause(apperrors.ErrDatabaseFailure, err), "database.dialect")
	}

	return engine, nil
}

// dataSource 使用编码后的凭据构建 PostgreSQL URL，并采用有界 UTC 会话
func dataSource(cfg config.DatabaseConfig) string {
	query := url.Values{
		"sslmode":                             {cfg.SSLMode},
		"timezone":                            {"UTC"},
		"statement_timeout":                   {"25000"},
		"lock_timeout":                        {"10000"},
		"idle_in_transaction_session_timeout": {"60000"},
	}
	if cfg.SSLRootCert != "" {
		query.Set("sslrootcert", cfg.SSLRootCert)
	}

	// 用 URL 的独立字段组装连接串，用户名、密码和数据库路径由标准库转义
	address := url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword(cfg.User, cfg.Password),
		Host:     net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)),
		Path:     data.StrConcat("/", cfg.Name),
		RawPath:  data.StrConcat("/", url.PathEscape(cfg.Name)),
		RawQuery: query.Encode(),
	}
	return address.String()
}

// Cleanup 关闭数据库连接池
func Cleanup() {
	if E != nil {
		_ = E.Close()
	}
}

// JSON 对数据库 JSON 值进行编码和解码
type JSON struct{}

// Marshal 将数据库 JSON 值进行编码
func (JSON) Marshal(v any) ([]byte, error) { return json.Marshal(v) }

// Unmarshal 解码数据库 JSON 值
func (JSON) Unmarshal(data []byte, v any) error { return json.Unmarshal(data, v) }
