package auth

import (
	"context"
	"errors"
	"time"

	"xorm.io/xorm"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
)

// verificationState 记录连续失败情况，并为一个账号因素生成质询
type verificationState struct {
	CredentialStamp string `xorm:"'credential_stamp'"`
	Failures        int
	Epoch           int64
	LockedUntil     *time.Time `xorm:"timestampz 'locked_until'"`
}

// verificationGuard 拥有锁定账号的决定及其事务结果
type verificationGuard struct {
	ctx       context.Context
	tx        *xorm.Session
	user      *model.User
	purpose   string
	settings  policy.Settings
	state     verificationState
	now       time.Time
	valid     bool
	rejection error
	dirty     bool
}

// withVerificationGuard 按顺序记录账号验证因素的结果，并在同一事务中提交锁定状态与通知
func withVerificationGuard(ctx context.Context, user *model.User, purpose string, inspect func(*verificationGuard) error) (*verificationGuard, error) {
	var guard *verificationGuard
	operation := "auth.verification.begin"
	err := database.Transact(ctx, database.ForContext(ctx), func(tx *xorm.Session) error {
		operation = "auth.verification.account"

		// 在当前事务中锁定账号并复核凭据版本，后续写入使用同一份账号状态
		if err := LockUser(tx, user); err != nil {
			return err
		}

		operation = "auth.verification.policy"
		settings, err := policy.GetIn(ctx, tx)
		if err != nil {
			return err
		}
		if settings.LockoutAttempts < 3 || settings.LockoutAttempts > 100 || settings.LockoutMinutes < 1 || settings.LockoutMinutes > 1440 {
			return apperrors.ErrPolicyUnavailable
		}

		operation = "auth.verification.state"
		guard = &verificationGuard{ctx: ctx, tx: tx, user: user, purpose: purpose, settings: settings, now: time.Now().UTC()}
		if err := guard.load(); err != nil {
			return err
		}

		// 被锁定调用者无法检查或消耗验证因素
		operation = "auth.verification.check"
		if guard.state.LockedUntil != nil && guard.state.LockedUntil.After(guard.now) {
			guard.rejection = guard.lockedError()
		} else if inspect != nil {
			if err := inspect(guard); err != nil {
				return err
			}
		}

		operation = "auth.verification.save"
		if err := guard.save(); err != nil {
			return err
		}
		operation = "auth.verification.commit"
		return nil
	})
	if err != nil {
		return nil, verificationFailure(ctx, err, operation)
	}
	return guard, nil
}

// load 在检查验证因素之前，先对当前凭据和过期的锁定信息进行协调处理
func (guard *verificationGuard) load() error {
	credential := guard.user.TOTPSecret

	if guard.purpose == "reauthentication" {
		credential = guard.user.PasswordHash
	}

	stamp := security.Digest(credential)
	_, err := guard.tx.Exec(`INSERT INTO auth_verification_attempts(user_id,purpose,credential_stamp) VALUES(?,?,?)
  ON CONFLICT(user_id,purpose) DO NOTHING`, guard.user.ID, guard.purpose, stamp)

	if err != nil {
		return err
	}

	found, err := guard.tx.Table("auth_verification_attempts").
		Cols("credential_stamp", "failures", "epoch", "locked_until").
		Where("user_id=? AND purpose=?", guard.user.ID, guard.purpose).ForUpdate().Get(&guard.state)

	if err != nil {
		return err
	}

	if !found {
		return apperrors.ErrServiceUnavailable
	}

	if guard.state.CredentialStamp != stamp {
		guard.state.CredentialStamp = stamp

		// 验证依据发生变化时推进版本，旧验证尝试无法更新新的失败计数
		guard.state.Epoch++
		guard.state.Failures, guard.state.LockedUntil, guard.dirty = 0, nil, true
	}

	if guard.state.LockedUntil != nil && !guard.state.LockedUntil.After(guard.now) {
		guard.state.Failures, guard.state.LockedUntil, guard.dirty = 0, nil, true
	}

	return nil
}

// save 仅当验证计数器或锁定状态发生变化时才会进行更新
func (guard *verificationGuard) save() error {
	if !guard.dirty {
		return nil
	}

	count, err := guard.tx.Table("auth_verification_attempts").
		Where("user_id=? AND purpose=?", guard.user.ID, guard.purpose).
		Update(map[string]any{
			"credential_stamp": guard.state.CredentialStamp,
			"failures":         guard.state.Failures,
			"epoch":            guard.state.Epoch,
			"locked_until":     guard.state.LockedUntil,
		})

	if err != nil {
		return err
	}

	// 失败次数和锁定期限必须写回该账号对应的验证记录，命中行数异常时终止验证
	if count != 1 {
		return apperrors.ErrServiceUnavailable
	}

	return nil
}

// lockedError 为正在验证的验证因素选择可操作的失败状态
func (guard *verificationGuard) lockedError() error {
	if guard.purpose == "reauthentication" {
		return apperrors.ErrReauthenticationLocked
	}

	return apperrors.ErrSecondFactorLocked
}

// verificationFailure 保留机密权限失败，并封装依赖原因
func verificationFailure(ctx context.Context, err error, operation string) error {
	if !apperrors.Known(err) {
		err = apperrors.WithCause(apperrors.ErrServiceUnavailable, errors.Join(err, ctx.Err()))
	}

	return apperrors.WithContext(err, operation)
}
