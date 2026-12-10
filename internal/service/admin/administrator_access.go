package admin

import (
	"context"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"

	"xorm.io/xorm"
)

// SetAdministratorAccess 更改可信本地操作员的管理员成员资格，并撤销其现有权限
func SetAdministratorAccess(ctx context.Context, engine *xorm.Engine, uid string, grant bool) (bool, error) {
	changed := false
	err := database.WithSessionTransaction(ctx, engine, func(tx *xorm.Session) (bool, error) {
		if err := auth.LockAdministratorSet(tx); err != nil {
			return false, apperrors.WithContext(err, "admin.membership.lock")
		}
		user, err := lockAdministratorTarget(tx, uid)
		if err != nil {
			return false, err
		}
		if user.Admin == grant {
			// 解除会员锁定，但不保留未改变的账号
			return false, nil
		}
		if err := checkAdministratorMembership(tx, user, grant); err != nil {
			return false, err
		}

		err = applyAdministratorMembership(ctx, tx, user, grant)
		changed = err == nil
		return changed, err
	})
	return err == nil && changed, resourceFailure(err, "admin.membership.set", uid)
}

// applyAdministratorMembership 在成员变更时持续保留撤销权限及其审计记录
func applyAdministratorMembership(ctx context.Context, tx *xorm.Session, user *model.User, grant bool) error {
	event := auditevent.AdminRevoke
	if grant {
		event = auditevent.AdminGrant
	}
	if _, err := tx.Table("users").Where("id=?", user.ID).SetExpr("updated_at", "clock_timestamp()").
		Update(map[string]any{"admin": grant}); err != nil {
		return apperrors.WithContext(err, "admin.membership.write")
	}

	// 在这次账号变更的事务中一并撤销现有会话、应用授权和个人令牌
	if err := repository.RevokeUser(ctx, tx, user); err != nil {
		return apperrors.WithContext(err, "admin.membership.revoke.authority")
	}
	record := &model.Audit{Actor: "cli", Target: user.UID, Event: event}
	return apperrors.WithContext(repository.WriteAudit(ctx, database.TransactionOf(tx), record), "admin.membership.audit")
}

// lockAdministratorTarget 锁定正在变更会员资格的账号
func lockAdministratorTarget(tx *xorm.Session, uid string) (*model.User, error) {
	var users []model.User
	if err := tx.Where("uid = ?", uid).ForUpdate().Find(&users); err != nil {
		return nil, err
	}
	if len(users) != 1 {
		return nil, apperrors.ErrUserNotFound
	}
	return &users[0], nil
}

// checkAdministratorMembership 在会员锁下执行授权或撤销要求
func checkAdministratorMembership(tx *xorm.Session, user *model.User, grant bool) error {
	if !grant {
		return keepAdministrator(tx, user)
	}
	if user.Disabled {
		return apperrors.ErrAdministratorAccountDisabled
	}
	return requireFactor(tx, user)
}

// keepAdministrator 确保写操作完成后至少保留一名已启用的管理员
func keepAdministrator(tx *xorm.Session, u *model.User) error {
	if !u.Admin || u.Disabled {
		return nil
	}

	// 核对还有其他启用的管理员，防止变更后无人能管理实例
	count, err := repository.CountOtherAdministrators(tx, u.ID)

	if err != nil {
		return err
	}

	if count == 0 {
		return apperrors.ErrLastAdministratorRequired
	}

	return nil
}

// requireFactor 在授予管理员访问权限之前，需要注册一个验证因素
func requireFactor(tx *xorm.Session, u *model.User) error {
	if u.TOTPSecret != "" {
		return nil
	}

	count, err := tx.Where("user_id = ?", u.ID).Count(new(model.Credential))

	if err != nil {
		return err
	}

	if count == 0 {
		return apperrors.ErrAdministratorEnrolmentRequired
	}

	return nil
}
