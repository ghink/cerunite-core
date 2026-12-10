// Package account 管理用户资料、凭据、会话和恢复功能
package account

import (
	"context"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"xorm.io/xorm"
)

// Authority 携带已验证的浏览器账号和审计证据
type Authority struct {
	// Session 是否为已认证的账号会话
	Session *model.Session
	// User 标识与会话绑定的账号
	User *model.User
	// Address 这是用于审计和认证的受信任客户端地址
	Address string
}

// RequireRecent 在最近的原始会话中授权更改凭据
func (a Authority) RequireRecent() error {
	if a.Session == nil || a.User == nil {
		return apperrors.ErrAuthenticationRequired
	}
	if a.Session.SupportStamp != "" {
		return apperrors.ErrOriginalAuthenticationRequired
	}
	if !auth.Recent(a.Session) {
		return apperrors.ErrRecentAuthenticationRequired
	}
	return nil
}

// failed 返回通用验证拒绝信息
func failed() error { return apperrors.ErrVerificationExpired }

// ChangePassword 验证当前密码，并在最近的权限下替换该密码
func ChangePassword(ctx context.Context, engine *xorm.Engine, a Authority, current, replacement string) error {
	if err := a.RequireRecent(); err != nil {
		return err
	}
	ctx = database.WithEngine(ctx, engine)
	checkAccount := func() error {
		if err := verifyCurrentPassword(ctx, a.User, current); err != nil {
			return err
		}
		return auth.RejectCurrentPassword(ctx, a.User, replacement)
	}

	// 按当前实例的密码策略验证候选密码，再把通过校验的结果交给写入步骤
	err := policy.WithPassword(ctx, replacement, a.User, checkAccount, func(candidate policy.PasswordWrite) error {
		return replacePassword(ctx, engine, a, candidate)
	})
	if err != nil {
		return err
	}
	auth.UnlockAfterPasswordChange(ctx, a.User)
	return nil
}

// verifyCurrentPassword 检查具有一个账号的原始密码
func verifyCurrentPassword(ctx context.Context, u *model.User, current string) error {
	if allowed, err := cache.Allow(ctx, "password-change", u.UID, 10, 5*time.Minute); err != nil {
		return err
	} else if !allowed {
		return failed()
	}

	if u.PasswordHash == "" {
		return nil
	}
	valid, err := security.VerifyPasswordContext(ctx, u.PasswordHash, current)
	if err != nil {
		return err
	}
	if !valid {
		return failed()
	}

	return nil
}

// SendContactCode 在请求替换联系人代码之前，先验证新的标识符
func SendContactCode(ctx context.Context, a Authority, identifier, audience string, browser func() string) (string, error) {
	if err := a.RequireRecent(); err != nil {
		return "", err
	}
	identifier, err := auth.NormaliseIdentifier(identifier)
	if err != nil {
		return "", apperrors.ErrContactIdentifierInvalid
	}
	id, err := auth.SendCode(ctx, identifier, "contact", browser(), audience, a.User.ID, a.Address, auth.SourceApplication{})
	return id, apperrors.WithContext(err, "account.contact_code")
}

// ChangeContact 验证新的联系人并撤销之前的会话
func ChangeContact(ctx context.Context, engine *xorm.Engine, a Authority, challengeID, code, browser, audience string) error {
	// 敏感操作要求近期认证，先核对当前会话的验证时间
	if err := a.RequireRecent(); err != nil {
		return err
	}
	challenge, err := auth.VerifyCode(ctx, challengeID, code, "contact", browser, audience, false)
	if err != nil {
		return auth.SessionFailure(err, apperrors.ErrVerificationExpired, "account.contact")
	}

	// 对照账号当前的认证状态，判断先前取得的身份凭据是否仍然有效
	if challenge.UserID != a.User.ID || challenge.Stamp != auth.AuthStamp(a.User) {
		return failed()
	}
	column := "phone"
	if strings.Contains(challenge.Identifier, "@") {
		column = "email"
	}
	if err := replaceContact(ctx, engine, a, challenge, challengeID, column); err != nil {
		return err
	}

	// 数据库操作已提交，此时才清理与这次操作对应的验证码挑战
	auth.ClearCommittedCode(ctx, challengeID, challenge, "account.contact.cleanup")
	return nil
}

// replacePassword 执行密码更改、撤销权限以及进行账号审计
func replacePassword(ctx context.Context, engine *xorm.Engine, a Authority, candidate policy.PasswordWrite) error {
	return withAccountTx(ctx, engine, a, auth.LockRecentAccount, "account.password.replace", func(tx *xorm.Session) error {
		if err := candidate.Hold(tx); err != nil {
			return err
		}
		if err := repository.ReplacePassword(ctx, tx, a.User, candidate.Hash, false); err != nil {
			return err
		}

		// 密码更新和审计一同提交，只有这笔事务成功才对外报告密码已更改
		return repository.WriteAudit(ctx, database.TransactionOf(tx),
			repository.AuditRecord(ctx, a.User.UID, a.User.UID, auditevent.AccountPasswordChange, a.Address),
		)
	})
}

// replaceContact 对经过验证的联系人、权限撤销以及账号审计进行执行
func replaceContact(ctx context.Context, engine *xorm.Engine, a Authority, challenge *auth.CodeChallenge, challengeID, column string) error {
	const operation = "account.contact.replace"
	return withAccountTx(ctx, engine, a, auth.LockRecentAccount, operation, func(tx *xorm.Session) error {
		if err := challenge.CheckContactPolicy(ctx, tx); err != nil {
			return err
		}
		before, err := repository.NewUserRepository(tx).ByID(a.User.ID)
		if err != nil {
			return err
		}
		after := *before
		if column == "email" {
			after.Email = &challenge.Identifier
		} else {
			after.Phone = &challenge.Identifier
		}
		after.UpdatedAt = time.Now().UTC()
		if err := repository.UpdateUserProfile(ctx, tx, before, &after, column, "updated_at"); err != nil {
			return contactUpdateFailure(err, column, a.User.UID)
		}

		// 在这次账号变更的事务中一并撤销现有会话、应用授权和个人令牌
		if err := repository.RevokeUser(ctx, tx, a.User); err != nil {
			return err
		}
		if err := repository.WriteAudit(ctx, database.TransactionOf(tx),
			repository.AuditRecord(ctx, a.User.UID, a.User.UID, auditevent.AccountContactChange, a.Address),
		); err != nil {
			return err
		}

		// 将验证后的证据与账号及审计记录保存在同一笔事务中
		return auth.SessionFailure(auth.ClaimContactCode(ctx, tx, challengeID, challenge), apperrors.ErrVerificationExpired, operation)
	})
}
