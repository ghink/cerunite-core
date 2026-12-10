package admin

import (
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"xorm.io/xorm"
)

// accountMutationAuthority 携带管理员账号变更所需的请求权限
type accountMutationAuthority struct {
	uid         string
	browser     auth.AdministratorAuthority
	lockMachine func(*xorm.Session) error
	auditRecord func(*model.User, string, string) *model.Audit
}

// mutationScope 标识某个操作是否可以改变管理员成员身份
type mutationScope uint8

const (
	ordinaryMutation mutationScope = iota
	administratorMutation
	administratorPromotion
	createAccountMutation
)

// lockMutationScope 仅保留当前或潜在管理员使用的会员资格保护
func lockMutationScope(tx *xorm.Session, authority accountMutationAuthority, scope mutationScope) (bool, error) {
	if scope == ordinaryMutation || scope == createAccountMutation || authority.lockMachine != nil {
		return false, nil
	}
	administrator := scope == administratorPromotion
	if !administrator {
		if _, err := tx.Table("users").Cols("admin").Where("uid=?", authority.uid).Get(&administrator); err != nil {
			return false, err
		}
	}
	if !administrator {
		return false, nil
	}
	return true, auth.LockAdministratorSet(tx)
}

// lockMutationAccounts 获取当前浏览器或设备的权限及其专属目标
func lockMutationAccounts(tx *xorm.Session, authority accountMutationAuthority) (*model.User, *model.User, error) {
	if authority.lockMachine != nil {
		if err := authority.lockMachine(tx); err != nil {
			return nil, nil, err
		}
		target, err := lockMachineMutationTarget(tx, authority.uid)
		return nil, target, err
	}
	return lockBrowserMutationAccounts(tx, authority)
}

// lockBrowserAccounts 通过不可变的账号标识符，为共享操作者和独占目标锁定下达命令
func lockBrowserAccounts(tx *xorm.Session, actorID, targetUID string) ([]model.User, error) {
	var initial []model.User

	// 按稳定的账号顺序获取操作者与目标记录，避免并发编辑以不同顺序加锁
	if err := tx.Where("id=? OR uid=?", actorID, targetUID).Asc("id").Find(&initial); err != nil {
		return nil, err
	}
	result := make([]model.User, 0, len(initial))
	for _, snapshot := range initial {
		query := "SELECT * FROM users WHERE id=? FOR SHARE"
		if snapshot.UID == targetUID {
			query = "SELECT * FROM users WHERE id=? FOR UPDATE"
		}
		var live model.User
		found, err := tx.SQL(query, snapshot.ID).Get(&live)
		if err != nil {
			return nil, err
		}
		if found {
			result = append(result, live)
		}
	}
	return result, nil
}

// validateMutationScope 在未经保护的成员身份变更之前，拒绝并发的晋升
func validateMutationScope(scope mutationScope, guarded bool, target *model.User) error {
	if scope != ordinaryMutation && !guarded && target != nil && target.Admin {
		return apperrors.WithContext(apperrors.ErrUserProfileChanged, "administrator.membership.changed")
	}
	return nil
}
