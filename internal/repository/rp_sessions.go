package repository

import (
	"context"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"github.com/lib/pq"
	"go.gh.ink/toolbox/data"
	"xorm.io/builder"
)

// RPSessionScope 指定需要一起结束的依赖方会话，各个非空条件必须同时满足
type RPSessionScope struct {
	// Subject 匹配账号的公共标识
	Subject string
	// SessionID 匹配签发授权的会话
	SessionID string
	// ClientID 匹配依赖方应用
	ClientID string
	// IdentityID 匹配小程序绑定的身份
	IdentityID string
	// ConnectionID 匹配小程序使用的平台连接
	ConnectionID string
}

// EndRPSessions 结束匹配的有效会话，并在调用者的事务中登记后端退出通知
func EndRPSessions(ctx context.Context, tx database.Transaction, scope RPSessionScope) error {
	selectors := builder.Eq{}
	for _, filter := range []struct{ column, value string }{
		{"subject", scope.Subject}, {"session_id", scope.SessionID}, {"client_id", scope.ClientID},
		{"native_identity_id", scope.IdentityID}, {"native_connection_id", scope.ConnectionID},
	} {
		if filter.value != "" {
			selectors[filter.column] = filter.value
		}
	}
	if len(selectors) == 0 {
		return apperrors.WithContext(apperrors.ErrInternal, "logout.session.scope")
	}

	// 状态更新与取回本次结束的会话必须是同一条语句
	update := builder.Postgres().Update(builder.Eq{"ended_at": builder.Expr("clock_timestamp()")}).
		From("oidc_rp_sessions").Where(selectors.And(builder.IsNull{"ended_at"}))
	query, args, err := update.ToSQL()
	if err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, data.StrConcat(query, " RETURNING sid,backchannel_uri"), args...)
	if err != nil {
		return err
	}
	defer rows.Close()

	var recipients []string
	for rows.Next() {
		var sid, endpoint string
		if err := rows.Scan(&sid, &endpoint); err != nil {
			return err
		}
		if endpoint != "" {
			recipients = append(recipients, sid)
		}
	}
	if err := rows.Err(); err != nil || len(recipients) == 0 {
		return err
	}

	// 端点和版本取自刚刚锁定的会话，一次写入本次新增的通知
	const enqueue = `INSERT INTO oidc_logout_jobs(sid,subject,client_id,logout_version,endpoint)
		SELECT sid,subject,client_id,logout_version,backchannel_uri FROM oidc_rp_sessions
		WHERE sid=ANY($1) ON CONFLICT(sid) DO NOTHING`
	_, err = tx.ExecContext(ctx, enqueue, pq.Array(recipients))
	return err
}
