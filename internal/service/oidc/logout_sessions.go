package oidc

import (
	"context"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"

	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

// bindRPSession 将令牌请求绑定到活跃的依赖方会话
func bindRPSession(ctx context.Context, tx database.Transaction, data *TokenData) error {
	if data.LogoutSessionID != "" {
		var active bool
		const findSession = `SELECT EXISTS(SELECT 1 FROM oidc_rp_sessions r JOIN oidc_clients c ON c.id=r.client_id
   WHERE r.sid=$1 AND r.subject=$2 AND r.session_id=$3 AND r.client_id=$4
    AND r.logout_version=c.logout_version AND r.ended_at IS NULL AND r.expires_at>clock_timestamp())`
		err := tx.QueryRowContext(ctx, findSession, data.LogoutSessionID, data.Subject, data.SessionID, data.ClientID).Scan(&active)
		if err != nil {
			return storageFailure(err, "oidc.rp_session.lookup")
		}
		if !active {
			return protocol.ErrInvalidGrant()
		}
	}

	// 为令牌族查找或生成会话标识符
	sid := data.LogoutSessionID
	if sid == "" {
		sid = security.Token()
	}

	// 保留依赖方会话及其原始注销配置
	var bound string
	const bindSession = `INSERT INTO oidc_rp_sessions(
  sid, subject, session_id, client_id, logout_version, backchannel_uri, frontchannel_uri, frontchannel_version,
  native_identity_id, native_connection_id, expires_at)
  SELECT $1,$2,$3,id,logout_version,backchannel_logout_uri,frontchannel_logout_uri,frontchannel_logout_version,
   $5,$6,clock_timestamp()+interval '2160 hours' FROM oidc_clients WHERE id=$4
  ON CONFLICT(session_id,client_id,logout_version) WHERE ended_at IS NULL
  DO UPDATE SET expires_at=greatest(oidc_rp_sessions.expires_at,EXCLUDED.expires_at)
  RETURNING sid`
	err := tx.QueryRowContext(ctx, bindSession,
		sid, data.Subject, data.SessionID, data.ClientID, data.NativeIdentityID, data.NativeConnectionID,
	).Scan(&bound)
	if err != nil {
		return storageFailure(err, "oidc.rp_session.bind")
	}

	// 验证保存的会话是否保留了原始的权限
	if data.LogoutSessionID != "" && bound != data.LogoutSessionID {
		return protocol.ErrInvalidGrant()
	}
	data.LogoutSessionID = bound
	return nil
}

// setLogoutSID 在令牌请求中设置依赖方会话标识符
func setLogoutSID(req op.TokenRequest, data *TokenData) {
	switch r := req.(type) {
	case *Request:
		r.LogoutSessionID = data.LogoutSessionID
	case *TokenData:
		r.LogoutSessionID = data.LogoutSessionID
	}
}

// logoutSID 从令牌请求中读取依赖方会话标识符
func logoutSID(req op.IDTokenRequest) string {
	switch r := req.(type) {
	case *Request:
		return r.LogoutSessionID
	case *TokenData:
		return r.LogoutSessionID
	}
	return ""
}
