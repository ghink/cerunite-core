package admin

import (
	"context"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/service/management"
	"xorm.io/xorm"
)

// OperationAuthority 携带浏览器凭证和管理员操作的受信任请求地址
type OperationAuthority struct {
	// Browser 绑定经过验证的管理员及其关联的账号会话
	Browser auth.AdministratorAuthority
	// Address 记录客户端地址以便审计变更
	Address string
}

// mutation 将审计归属与管理事务保护从验证的请求上下文中绑定
func (authority OperationAuthority) mutation(ctx context.Context) accountMutationAuthority {
	bound := accountMutationAuthority{
		browser: authority.Browser,
		auditRecord: func(actor *model.User, target, event string) *model.Audit {
			return management.RecordContext(ctx, actor, target, event, authority.Address)
		},
	}
	if management.PrincipalFromContext(ctx) != nil {
		bound.lockMachine = func(tx *xorm.Session) error { return management.AuthoriseWriteContext(ctx, tx) }
	}
	return bound
}

// account 将请求的账号 UID 与操作权限绑定
func (authority OperationAuthority) account(ctx context.Context, uid string) accountMutationAuthority {
	bound := authority.mutation(ctx)
	bound.uid = uid
	return bound
}

// writeOperation 在当前权限下执行资源变更操作，并记录相关审计信息
func writeOperation(
	ctx context.Context, engine *xorm.Engine, source OperationAuthority, event, target string,
	action func(*xorm.Session, *model.User) error,
) error {
	return writeAudited(ctx, engine, source.mutation(ctx), event, target, func(tx *xorm.Session, user *model.User, _ *model.Audit) error {
		return action(tx, user)
	})
}

// resourceFailure 保留存储故障的操作和受限的公共标识符
func resourceFailure(err error, operation, resourceID string) error {
	return apperrors.WithResourceID(apperrors.WithContext(err, operation), resourceID)
}
