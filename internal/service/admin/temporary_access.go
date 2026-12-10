package admin

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/management"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"xorm.io/xorm"
)

// TemporaryAccessInput 选择临时权限及其最大有效期
type TemporaryAccessInput struct {
	// Password 指定本次临时访问使用支持密码，停用此选项时采用 TOTP 暂停方式
	Password bool
	// Enable 在错误时发出支持权限或恢复其常规验证因素
	Enable bool
	// Value 当设置时，包含提议的支持密码
	Value string
	// DurationMinutes 将已颁发的权限限制为最多一天
	DurationMinutes int
}

// ChangeTemporaryAccess 为账号更新有限制的管理员支持访问权限
func ChangeTemporaryAccess(ctx context.Context, engine *xorm.Engine, source OperationAuthority, uid string, input TemporaryAccessInput) (*time.Time, error) {
	if management.PrincipalFromContext(ctx) != nil {
		return nil, apperrors.WithContext(apperrors.ErrAccessForbidden, "admin.temporary_access")
	}
	if input.Enable && (input.DurationMinutes < 1 || input.DurationMinutes > 1440) {
		return nil, apperrors.ErrTemporaryAccessDurationInvalid
	}

	if !input.Password || !input.Enable {
		return input.commit(ctx, engine, source, uid, policy.PasswordWrite{})
	}
	if !security.PasswordValid(input.Value) {
		return nil, apperrors.ErrTemporaryPasswordLengthInvalid
	}
	user, err := ReadAccount(ctx, engine, uid)
	if err != nil {
		return nil, err
	}

	var expires *time.Time

	// 按当前实例的密码策略验证候选密码，再把通过校验的结果交给写入步骤
	err = policy.WithPassword(database.WithEngine(ctx, engine), input.Value, user, nil, func(accepted policy.PasswordWrite) error {
		var issueErr error
		expires, issueErr = input.commit(ctx, engine, source, uid, accepted)
		return issueErr
	})
	return expires, err
}

// commit 存储所需的支持权限及其当前的密码要求
func (input TemporaryAccessInput) commit(
	ctx context.Context, engine *xorm.Engine, source OperationAuthority, uid string, accepted policy.PasswordWrite,
) (*time.Time, error) {
	event := temporaryAccessEvent(input.Password, input.Enable)
	var expires *time.Time

	// 在账号变更事务中取得当前目标，后面的修改都针对锁定的账号记录
	err := mutateAccount(ctx, engine, source.account(ctx, uid), event, ordinaryMutation, func(tx *xorm.Session, u, actor *model.User) error {
		if input.Password && input.Enable {
			if err := accepted.Hold(tx); err != nil {
				return err
			}
		}
		var err error
		expires, err = applyTemporaryAccess(ctx, tx, u, actor, input.Password, input.Enable, accepted.Hash, input.DurationMinutes)
		return err
	})
	return expires, err
}

// temporaryAccessEvent 为支持访问变更选择审计类别
func temporaryAccessEvent(password, enable bool) string {
	event := auditevent.AdminUserTemporaryPasswordRevoked
	if password && enable {
		event = auditevent.AdminUserTemporaryPasswordSet
	}
	if !password {
		event = auditevent.AdminUserTOTPResumed
		if enable {
			event = auditevent.AdminUserTOTPPaused
		}
	}
	return event
}

// applyTemporaryAccess 更改有界支持凭据并撤销先前的支持权限
func applyTemporaryAccess(
	ctx context.Context, tx *xorm.Session, u, actor *model.User, password, enable bool, hash string, durationMinutes int,
) (*time.Time, error) {
	// 目标账号与操作者相同时拒绝这项管理操作
	if err := noSelf(u, actor); err != nil {
		return nil, err
	}
	if enable && u.Disabled {
		return nil, apperrors.ErrTemporaryAccessAccountDisabled
	}
	if !password && enable && u.TOTPSecret == "" {
		return nil, apperrors.ErrTOTPNotEnabled
	}

	now, err := database.WallClock(tx)
	if err != nil {
		return nil, apperrors.WithContext(err, "admin.user.temporary.clock")
	}
	var expires *time.Time
	if enable {
		deadline := now.Add(time.Duration(durationMinutes) * time.Minute)
		expires = &deadline
	}
	updates := map[string]any{"updated_at": now}
	if password {
		u.TemporaryPasswordHash, u.TemporaryPasswordExpiresAt = hash, expires
		updates["temporary_password_hash"], updates["temporary_password_expires_at"] = hash, expires
	} else {
		u.TOTPPausedUntil = expires
		updates["totp_paused_until"] = expires
	}
	if _, err := tx.Table(new(model.User)).Where("id=?", u.ID).Update(updates); err != nil {
		return nil, err
	}

	// 撤销源自临时支持的会话和授权
	var sessions []model.Session
	if err := tx.Where("user_id=? AND support_stamp<>''", u.ID).Find(&sessions); err != nil {
		return nil, err
	}
	for _, session := range sessions {
		if _, err := repository.RevokeSession(ctx, tx, u, session.ID); err != nil {
			return nil, err
		}
	}
	if err := repository.RevokeSupportGrants(ctx, tx, u); err != nil {
		return nil, err
	}
	return expires, nil
}
