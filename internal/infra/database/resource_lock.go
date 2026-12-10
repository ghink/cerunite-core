package database

import (
	"xorm.io/xorm"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// AdministratorSetLockKey 为管理员会员身份识别事务锁定
const AdministratorSetLockKey int64 = 684039821066

// IdentityPolicyLockKey 为设置和连接器依赖项识别事务锁
const IdentityPolicyLockKey int64 = 684039821067

// LockResource 在调用者的事务中，对指定的资源进行不变化处理
func LockResource(tx *xorm.Session, resource string) error {
	_, err := tx.Exec("SELECT pg_advisory_xact_lock(hashtextextended(?,0))", resource)
	return apperrors.WithContext(apperrors.WithCause(apperrors.ErrServiceUnavailable, err), "database.resource_lock")
}

// LockSharedIdentityPolicy 在事务完成之前，保持当前的身份设置
func LockSharedIdentityPolicy(tx *xorm.Session) error {
	_, err := tx.Exec("SELECT pg_advisory_xact_lock_shared(?)", IdentityPolicyLockKey)
	return err
}
