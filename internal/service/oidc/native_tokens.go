package oidc

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"

	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"go.gh.ink/toolbox/data"
)

// nativeGrantPredicate 将授权与实际的活跃平台、身份和原生会话绑定
const nativeGrantPredicate = `
 FROM native_sessions n
 JOIN sessions s ON s.id=n.session_id
 JOIN mini_identities i ON i.id=n.identity_id
 JOIN platform_connections c ON c.id=n.connection_id
 WHERE n.session_id=$1 AND n.connection_id=$2 AND n.authority_epoch=$3
 AND n.identity_id=$4 AND c.client_id=$5 AND c.authority_epoch=n.authority_epoch
 AND c.status='active' AND i.user_id=s.user_id AND i.platform=c.platform
 AND i.app_id=c.app_id AND s.audience='native' AND s.expires_at>clock_timestamp()`

var lockNativeGrantSQL = data.StrConcat("SELECT s.user_id,s.authentication::text,s.auth_time", nativeGrantPredicate, " FOR SHARE OF c,i,s")

// lockNativeGrant 锁定并验证与本地授权相关的身份和权限
func lockNativeGrant(ctx context.Context, tx database.Transaction, t *TokenData, userID string) error {
	var id, proof string
	var authenticatedAt time.Time

	if err := tx.QueryRowContext(
		ctx,
		lockNativeGrantSQL,
		t.SessionID,
		t.NativeConnectionID,
		t.NativeEpoch,
		t.NativeIdentityID,
		t.ClientID,
	).Scan(
		&id,
		&proof,
		&authenticatedAt,
	); err != nil {
		return grantReadFailure(err, protocol.ErrInvalidGrant(), "oidc.native.grant")
	}

	// 将事务内读出的用户身份与原认证证据核对，再允许发放令牌
	if id != userID || !matchesGrantProof(proof, authenticatedAt, t) {
		return protocol.ErrInvalidGrant()
	}

	return nil
}

var checkNativeAccessSQL = data.StrConcat("SELECT (SELECT uid FROM users WHERE id=s.user_id),s.authentication::text,s.auth_time", nativeGrantPredicate)

// checkNativeAccess 验证平台连接和本地会话是否仍然有效
func checkNativeAccess(ctx context.Context, t *TokenData) error {
	var uid, proof string
	var authenticatedAt time.Time

	if err := database.ForContext(ctx).DB().DB.QueryRowContext(
		ctx,
		checkNativeAccessSQL,
		t.SessionID,
		t.NativeConnectionID,
		t.NativeEpoch,
		t.NativeIdentityID,
		t.ClientID,
	).Scan(
		&uid,
		&proof,
		&authenticatedAt,
	); err != nil {
		return grantReadFailure(err, protocol.ErrInvalidGrant(), "oidc.native.access")
	}

	// 复核令牌主体和原认证证据，确保访问仍归属于完成登录的用户
	if uid != t.Subject || !matchesGrantProof(proof, authenticatedAt, t) {
		return protocol.ErrInvalidGrant()
	}

	return nil
}
