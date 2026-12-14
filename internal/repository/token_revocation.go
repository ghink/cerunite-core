package repository

import (
	"context"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"xorm.io/builder"
)

// TokenGrantScope 选择已经被调用者权限锁保护的令牌行
type TokenGrantScope struct {
	// Subject 标识拥有该账号的唯一 UID
	Subject *string
	// ClientID 选择一个依赖方
	ClientID *string
	// SessionID 选择从账号或支持会话中颁发的令牌
	SessionID *string
	// Family 选择刷新授权家族
	Family *string
	// NativeIdentityID 选择链接的平台身份作为原始凭据
	NativeIdentityID *string
	// SupportOnly 选择在临时支持权限下颁发的令牌
	SupportOnly bool
	// AccessOnly 限制操作仅适用于未附带刷新授权的访问令牌
	AccessOnly bool
	// IncludeRevoked 保留已撤销行的全域撤销语义
	IncludeRevoked bool
}

// RevokeTokenGrants 标记在调用者的事务中已被撤销的选定访问和刷新授权
func RevokeTokenGrants(ctx context.Context, tx database.Transaction, scope TokenGrantScope) (bool, error) {
	selectors := builder.Eq{}

	// 将选择器绑定到固定列表达式，并拒绝未解析的撤销操作
	for _, field := range []struct {
		column string
		value  *string
	}{
		{"subject", scope.Subject}, {"client_id", scope.ClientID}, {"session_id", scope.SessionID},
		{"family", scope.Family}, {"COALESCE(data::jsonb->>'native_identity_id',data::jsonb->>'NativeIdentityID')", scope.NativeIdentityID},
	} {
		if field.value != nil {
			selectors[field.column] = *field.value
		}
	}

	// 需要显式的资源选择器，并应用授权过滤器
	if len(selectors) == 0 {
		return false, apperrors.WithContext(apperrors.ErrInternal, "grants.revocation.scope")
	}
	var condition builder.Cond = selectors
	if scope.SupportOnly {
		condition = condition.And(builder.Expr("COALESCE(data::jsonb->>'support_stamp',data::jsonb->>'SupportStamp','')<>''"))
	}
	if !scope.IncludeRevoked {
		condition = condition.And(builder.Eq{"revoked": false})
	}

	// 首先更新访问凭据，并报告是否有选中的行发生了变化
	tables := []string{"oidc_tokens"}
	if !scope.AccessOnly {
		tables = append(tables, "oidc_refresh")
	}
	changed := false
	for _, table := range tables {
		update := builder.Postgres().Update(builder.Eq{"revoked": true}).From(table).Where(condition)
		result, err := database.ExecBuilder(ctx, tx, update)
		if err != nil {
			return false, apperrors.WithContext(err, "grants.revocation.write")
		}

		// 任一类授权记录被更新，就将本次撤销标记为已生效
		count, err := result.RowsAffected()
		if err != nil {
			return false, apperrors.WithContext(err, "grants.revocation.count")
		}
		changed = changed || count > 0
	}
	return changed, nil
}
