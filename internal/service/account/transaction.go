package account

import (
	"context"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	authsvc "git.ghink.net/ghink/cerunite-core/internal/service/auth"

	"xorm.io/xorm"
)

// accountLock 验证事务中变更所需的浏览器权限
type accountLock func(*xorm.Session, *model.Session, *model.User) error

// withAccountTx 使用提供的账号权限和引擎执行变更操作
func withAccountTx(ctx context.Context, engine *xorm.Engine, a Authority, lock accountLock, operation string, mutate func(*xorm.Session) error) error {
	return database.Transact(ctx, engine, func(tx *xorm.Session) error {
		if err := lock(tx, a.Session, a.User); err != nil {
			return authsvc.SessionFailure(err, apperrors.ErrVerificationExpired, operation)
		}
		return mutate(tx)
	})
}
