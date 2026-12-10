package management

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// ClientAuthentication 包含管理客户端身份验证和请求来源
type ClientAuthentication struct {
	// ID 标识管理凭据
	ID string
	// Secret 验证当前凭据的持有情况
	Secret string
	// Address 记录用于审计的信任来源
	Address string
}

// IssuedToken 携带新的持有者和已验证的凭证标识符
type IssuedToken struct {
	// CredentialID 标识已验证的管理凭据
	CredentialID string
	// AccessToken 一次性返回的持票人
	AccessToken string
	// ExpiresIn 以秒为单位指定其剩余有效期
	ExpiresIn int
}

// lockBasic 验证凭据行锁定下的管理客户端凭据
func lockBasic(ctx context.Context, tx *xorm.Session, input ClientAuthentication) (*credential, error) {
	// 先核验此用途对应的令牌前缀、编码和长度
	if !security.ValidPurposeToken(input.ID, "mc_") || !security.ValidPurposeToken(input.Secret, "mcs_") {
		return nil, apperrors.ErrAuthenticationRequired
	}
	var rows []credential
	if err := tx.Where("id=?", input.ID).ForUpdate().Find(&rows); err != nil {
		return nil, apperrors.WithContext(err, "management.credential.lock")
	}
	if len(rows) != 1 || rows[0].RevokedAt != nil || !security.Equal(rows[0].SecretHash, security.Digest(input.Secret)) {
		return nil, apperrors.ErrAuthenticationRequired
	}
	now, err := database.WallClock(tx)
	if err != nil {
		return nil, apperrors.WithContext(err, "management.credential.clock")
	}
	if !rows[0].ExpiresAt.After(now) {
		return nil, apperrors.ErrAuthenticationRequired
	}

	// 在验证其密钥后，才应用凭据授权
	if allowed, err := cache.Allow(ctx, "management-auth-client", input.ID, 30, time.Minute); err != nil {
		return nil, err
	} else if !allowed {
		return nil, apperrors.ErrRequestRateLimited
	}
	return &rows[0], nil
}

// IssueToken 验证一个管理凭据，并在一次事务中发出一个有界持有者
func IssueToken(ctx context.Context, engine *xorm.Engine, input ClientAuthentication) (IssuedToken, error) {
	var result IssuedToken
	err := database.Transact(ctx, engine, func(tx *xorm.Session) error {
		item, err := lockBasic(ctx, tx, input)
		if err != nil {
			return err
		}
		result.CredentialID = item.ID
		return issueLockedToken(WithMachineAudit(ctx, item.ID), tx, item, input.Address, &result)
	})
	if err != nil {
		return IssuedToken{CredentialID: result.CredentialID}, apperrors.WithContext(err, "management.token.issue")
	}
	return result, nil
}

// issueLockedToken 在持久化管理载体之前，强制执行凭据到期和容量限制
func issueLockedToken(ctx context.Context, tx *xorm.Session, item *credential, address string, result *IssuedToken) error {
	now, err := database.WallClock(tx)
	if err != nil {
		return apperrors.WithContext(err, "management.token.clock")
	}
	seconds := min(300, int(item.ExpiresAt.Sub(now).Seconds()))
	if seconds < 1 {
		return apperrors.WithContext(apperrors.ErrOAuthInvalidClient, "management.token")
	}
	available, err := tokenCapacity(tx, item.ID)
	if err != nil {
		return err
	}
	if !available {
		return apperrors.WithContext(apperrors.ErrOAuthTemporarilyUnavailable, "management.token")
	}
	result.ExpiresIn = seconds
	result.AccessToken, err = persistToken(ctx, tx, item, now, seconds, address)
	return err
}

// EndToken 撤销由认证的管理凭据所拥有的凭证
func EndToken(ctx context.Context, engine *xorm.Engine, input ClientAuthentication, raw string) (string, error) {
	var credentialID string
	err := database.Transact(ctx, engine, func(tx *xorm.Session) error {
		item, err := lockBasic(ctx, tx, input)
		if err != nil {
			return err
		}
		credentialID = item.ID
		return revokeLockedToken(WithMachineAudit(ctx, item.ID), tx, item.ID, raw, input.Address)
	})
	return credentialID, apperrors.WithContext(err, "management.token.revoke")
}

// revokeLockedToken 仅当拥有存储的凭证时，才记录撤销信息
func revokeLockedToken(ctx context.Context, tx *xorm.Session, id, raw, address string) error {
	affected, err := tx.Table("management_tokens").
		Where("credential_id=? AND hash=?", id, security.Digest(raw)).Delete()
	if err != nil {
		return err
	}

	// 实际删除了令牌才记录撤销事件，重复请求无需再写一次
	if affected == 0 {
		return nil
	}
	record := repository.AuditRecord(ctx, data.StrConcat("machine:", id), id, auditevent.ManagementTokenRevoked, address)
	record.Details = map[string]any{"credential_id": id, "credential_type": "management"}

	// 用机器凭据标识作为审计主体，记录此次管理令牌撤销
	return repository.WriteAudit(ctx, database.TransactionOf(tx), record)
}
