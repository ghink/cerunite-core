package repository

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"go.gh.ink/toolbox/data"
	"xorm.io/builder"
)

// IssuedToken 包含 OIDC 凭据的持久数据和源权限
type IssuedToken struct {
	// Key 包含访问标识符或刷新令牌摘要
	Key string
	// Subject 通过其公共标识符来识别账号
	Subject string
	// ClientID 标识接收应用程序
	ClientID string
	// Family 标识可撤销的凭据族
	Family string
	// SessionID 标识源会话
	SessionID string
	// Data 包含序列化的声明和发行状态
	Data []byte
	// ExpiresAt 限制存储凭据的生命周期
	ExpiresAt time.Time
}

// RefreshTokenRecord 包含刷新凭据的持久状态和权限
type RefreshTokenRecord struct {
	// ClientID 标识拥有该凭据的应用
	ClientID string
	// Data 包含原始的授权权限
	Data string
	// Family 标识可撤销的凭据族
	Family string
	// Used 记录之前的成功消费行为
	Used bool
	// Revoked 记录凭据的撤销
	Revoked bool
	// Expired 报告凭据是否已达到其数据库截止时间
	Expired bool
}

// ReadRefreshToken 通过摘要查找一个刷新凭据
func ReadRefreshToken(ctx context.Context, db database.Transaction, digest string) (RefreshTokenRecord, error) {
	var token RefreshTokenRecord
	query := builder.Postgres().Select("data", "family", "used", "revoked", "expires_at<=clock_timestamp()", "client_id").
		From("oidc_refresh").Where(builder.Eq{"hash": digest})
	err := database.ScanBuilder(ctx, db, query, &token.Data, &token.Family, &token.Used, &token.Revoked, &token.Expired, &token.ClientID)
	return token, err
}

// RefreshClaim 描述使用刷新凭据后的结果
type RefreshClaim uint8

const (
	// RefreshUnavailable 标识缺失、过期或已被撤销的凭据
	RefreshUnavailable RefreshClaim = iota
	// RefreshClaimed 记录当前事务中的消费情况
	RefreshClaimed
	// RefreshReplayed 表示凭据已在先前的事务中兑换
	RefreshReplayed
)

const refreshTokenFilter = " WHERE hash=$1 AND subject=$2 AND client_id=$3 AND family=$4"

var lockRefreshTokenSQL = data.StrConcat("SELECT used,revoked FROM oidc_refresh", refreshTokenFilter, " FOR UPDATE")

// ClaimRefreshToken 锁定匹配的行，如果仍然授予刷新权限，则消耗该行
func ClaimRefreshToken(ctx context.Context, tx database.Transaction, digest, subject, clientID, family string) (RefreshClaim, error) {
	var used, revoked bool
	err := tx.QueryRowContext(ctx, lockRefreshTokenSQL, digest, subject, clientID, family).Scan(&used, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return RefreshUnavailable, nil
	}
	if err != nil || revoked {
		return RefreshUnavailable, err
	}
	if used {
		return RefreshReplayed, nil
	}

	// 在写入时检查有效期，因此等待权限锁定的时间会被计入统计中
	filter := builder.Eq{"hash": digest, "subject": subject, "client_id": clientID, "family": family}
	update := builder.Postgres().Update(builder.Eq{"used": true}).From("oidc_refresh").
		Where(filter.And(builder.Expr("expires_at>clock_timestamp()")))
	result, err := database.ExecBuilder(ctx, tx, update)
	if err != nil {
		return RefreshUnavailable, err
	}

	// 只有成功更新一条刷新记录的调用方才取得兑换资格
	count, err := result.RowsAffected()
	if err != nil || count != 1 {
		return RefreshUnavailable, err
	}
	return RefreshClaimed, nil
}

// ReadLiveAccessToken 检索活跃访问凭据的声明和生命周期
func ReadLiveAccessToken(ctx context.Context, db database.Transaction, id, subject string) (string, time.Time, error) {
	var data string
	var expires time.Time
	query := builder.Postgres().Select("data", "expires_at").From("oidc_tokens").
		Where(builder.Eq{"id": id, "subject": subject, "revoked": false}.And(builder.Expr("expires_at>now()")))
	err := database.ScanBuilder(ctx, db, query, &data, &expires)
	return data, expires, err
}

// ReadLiveRefreshSubject 为给定的应用查找刷新凭据的主体信息
func ReadLiveRefreshSubject(ctx context.Context, db database.Transaction, digest, clientID string) (string, error) {
	var subject string
	query := builder.Postgres().Select("subject").From("oidc_refresh").
		Where(builder.Eq{"hash": digest, "client_id": clientID, "revoked": false}.And(builder.Expr("expires_at>now()")))
	err := database.ScanBuilder(ctx, db, query, &subject)
	return subject, err
}

// FindTokenFamily 查找用于撤销应用的凭据的家族信息
func FindTokenFamily(ctx context.Context, db database.Transaction, token, digest, subject, clientID string) (string, error) {
	var family string
	refresh := builder.Postgres().Select("family").From("oidc_refresh").Where(builder.Eq{"hash": digest, "client_id": clientID})
	err := database.ScanBuilder(ctx, db, refresh, &family)
	if errors.Is(err, sql.ErrNoRows) {
		access := builder.Postgres().Select("family").From("oidc_tokens").Where(builder.Eq{"id": token, "client_id": clientID, "subject": subject})
		err = database.ScanBuilder(ctx, db, access, &family)
	}
	return family, err
}

// InsertAccessToken 在签发方的事务中存储一个访问凭据
func InsertAccessToken(ctx context.Context, tx database.Transaction, token IssuedToken) error {
	return insertIssuedToken(ctx, tx, "oidc_tokens", "id", token)
}

// InsertRefreshToken 存储一个刷新摘要及其原始的授权信息
func InsertRefreshToken(ctx context.Context, tx database.Transaction, token IssuedToken) error {
	return insertIssuedToken(ctx, tx, "oidc_refresh", "hash", token)
}

// insertIssuedToken 绑定凭据的通用存储列
func insertIssuedToken(ctx context.Context, tx database.Transaction, table, keyColumn string, token IssuedToken) error {
	row := builder.Eq{
		keyColumn: token.Key, "subject": token.Subject, "client_id": token.ClientID, "family": token.Family,
		"data": string(token.Data), "expires_at": token.ExpiresAt, "session_id": token.SessionID,
	}
	_, err := database.ExecBuilder(ctx, tx, builder.Postgres().Insert(row).Into(table))
	return err
}
