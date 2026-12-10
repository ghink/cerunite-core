package admin

import (
	"context"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/repository"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"xorm.io/xorm"
)

// writeAudited 保留当前的操作权限，并将操作记录与资源变更一起提交
func writeAudited(
	ctx context.Context, engine *xorm.Engine, authority accountMutationAuthority, event, target string,
	action func(*xorm.Session, *model.User, *model.Audit) error,
) error {
	return database.Transact(ctx, engine, func(tx *xorm.Session) error {
		// 在事务中重新检查写入者的权限，再执行资源变更
		user, err := lockWriterAuthority(tx, authority)
		if err != nil {
			return apperrors.WithContext(err, "admin.write.authority")
		}
		record := authority.auditRecord(user, target, event)
		if err := action(tx, user, record); err != nil {
			return err
		}
		return apperrors.WithContext(repository.WriteAudit(ctx, database.TransactionOf(tx), record), "admin.write.audit")
	})
}
