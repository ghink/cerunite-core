package policy

import (
	"context"
	"errors"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"xorm.io/xorm"
)

// PasswordWrite 将密码哈希值与接受该哈希值的设置修订版本绑定
type PasswordWrite struct {
	// Hash 包含该凭据所接受的密码哈希值
	Hash     string
	revision int64
}

// Hold 需要验证的策略保持最新，直到凭据写入操作完成
func (p PasswordWrite) Hold(tx *xorm.Session) error {
	_, revision, err := LockedRevision(tx)
	if err != nil {
		return err
	}
	if revision != p.revision {
		return apperrors.ErrSettingsChanged
	}
	return nil
}

// HoldForContact 在注册账号之前，会同时验证密码和联系信息
func (p PasswordWrite) HoldForContact(tx *xorm.Session, identifier string, publicRegistration bool) error {
	return checkContactAdmission(tx, identifier, publicRegistration, &p)
}

// WithPassword 验证候选者，检查一次账号证据，并将写入操作绑定到当前策略
func WithPassword(ctx context.Context, raw string, user *model.User, checkAccount func() error, write func(PasswordWrite) error) error {
	engine := database.ForContext(ctx)
	if engine == nil {
		return apperrors.ErrPolicyUnavailable
	}
	var accepted PasswordWrite
	for range 2 {
		session := engine.NewSession().Context(ctx)
		settings, revision, err := ReadRevision(session)
		session.Close()
		if err != nil {
			return err
		}
		if err = validatePassword(ctx, settings, raw, user); err != nil {
			return err
		}

		// 在设置修改时，复用已验证的账号证据和哈希值
		if accepted.Hash == "" {
			if checkAccount != nil {
				if err = checkAccount(); err != nil {
					return err
				}
			}
			accepted.Hash, err = security.HashPasswordContext(ctx, raw)
			if err != nil {
				return err
			}
		}
		accepted.revision = revision
		if err = write(accepted); !errors.Is(err, apperrors.ErrSettingsChanged) {
			return err
		}
	}
	return apperrors.ErrSettingsChanged
}
