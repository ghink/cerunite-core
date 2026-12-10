package account

import (
	"context"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"xorm.io/xorm"
)

// ClearAvatar 清除账号头像，并在会话锁定下记录其审计记录
func ClearAvatar(ctx context.Context, engine *xorm.Engine, a Authority) error {
	return withAccountTx(ctx, engine, a, auth.LockCurrent, "account.avatar.remove", func(tx *xorm.Session) error {
		if err := repository.RetireReplacedAvatar(tx, a.User.ID, ""); err != nil {
			return err
		}
		if _, err := tx.Table("users").Where("id=?", a.User.ID).SetExpr("updated_at", "now()").
			Update(map[string]any{"avatar_url": ""}); err != nil {
			return apperrors.WithContext(err, "account.avatar.clear")
		}
		record := repository.AuditRecord(ctx, a.User.UID, a.User.UID, auditevent.AccountAvatarRemoved, a.Address)
		return repository.WriteAudit(ctx, database.TransactionOf(tx), record)
	})
}
