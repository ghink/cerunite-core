// Package management 验证服务程序身份，此处不接受用户或浏览器会话凭据
package management

import (
	"context"
	"strings"
	"time"
	"unicode"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

type credential struct {
	ID         string     `xorm:"pk 'id'" json:"client_id"`
	Name       string     `json:"name"`
	SecretHash string     `xorm:"'secret_hash'" json:"-"`
	Revision   int64      `json:"revision"`
	CreatedBy  string     `xorm:"'created_by'" json:"created_by"`
	CreatedAt  time.Time  `xorm:"'created_at'" json:"created_at"`
	ExpiresAt  time.Time  `xorm:"'expires_at'" json:"expires_at"`
	LastUsedAt *time.Time `xorm:"'last_used_at'" json:"last_used_at"`
	RotatedAt  *time.Time `xorm:"'rotated_at'" json:"rotated_at"`
	RevokedAt  *time.Time `xorm:"'revoked_at'" json:"revoked_at"`
}

// TableName 返回数据库表名
func (credential) TableName() string { return "management_credentials" }

// CredentialView 公开管理凭据的公开元数据
type CredentialView struct {
	// ID 标识管理客户端
	ID string `json:"client_id"`
	// Name 是可见的凭证标签
	Name string `json:"name"`
	// Revision 标识正在使用的凭据生成方式
	Revision int64 `json:"revision"`
	// CreatedBy 标识颁发凭据的管理员
	CreatedBy string `json:"created_by"`
	// CreatedAt 记录发布时间
	CreatedAt time.Time `json:"created_at"`
	// ExpiresAt 凭据权限的结束
	ExpiresAt time.Time `json:"expires_at"`
	// LastUsedAt 记录最后一次令牌发放
	LastUsedAt *time.Time `json:"last_used_at"`
	// RotatedAt 记录最新的密钥替换信息
	RotatedAt *time.Time `json:"rotated_at"`
	// RevokedAt 记录永久性的撤销
	RevokedAt *time.Time `json:"revoked_at"`
}

// view 为浏览器选择管理凭据元数据
func (item credential) view() CredentialView {
	return CredentialView{
		ID: item.ID, Name: item.Name, Revision: item.Revision, CreatedBy: item.CreatedBy,
		CreatedAt: item.CreatedAt, ExpiresAt: item.ExpiresAt, LastUsedAt: item.LastUsedAt, RotatedAt: item.RotatedAt, RevokedAt: item.RevokedAt,
	}
}

// browserWrite 授权并执行由浏览器管理的凭据变更
func browserWrite(ctx context.Context, engine *xorm.Engine, authority auth.AdministratorAuthority, action func(*xorm.Session, *model.User) error) error {
	if err := authority.Validate(); err != nil {
		return err
	}
	return database.Transact(ctx, engine, func(tx *xorm.Session) error {
		u, err := authority.Lock(tx)
		if err != nil {
			return err
		}
		return action(tx, u)
	})
}

// ListCredentials 返回一页管理凭据历史记录，优先显示活跃的凭据
func ListCredentials(ctx context.Context, engine *xorm.Engine, page model.Page) ([]CredentialView, int64, error) {
	items := []credential{}
	const order = "(revoked_at IS NULL AND expires_at>clock_timestamp()) DESC,created_at DESC,id"
	total, err := engine.Context(ctx).OrderBy(order).Limit(page.Size, page.Offset()).FindAndCount(&items)
	if err != nil {
		return nil, 0, apperrors.WithContext(err, "admin.management_credentials.history")
	}
	views := make([]CredentialView, len(items))
	for i, item := range items {
		views[i] = item.view()
	}
	return views, total, nil
}

// CreateCredential 在当前管理员权限下颁发管理凭据
func CreateCredential(
	ctx context.Context, engine *xorm.Engine, authority auth.AdministratorAuthority, name string, days int, address string,
) (CredentialView, string, error) {
	name = strings.TrimSpace(name)
	if days < 1 || days > 365 || len([]rune(name)) < 1 || len([]rune(name)) > 80 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return CredentialView{}, "", apperrors.WithContext(apperrors.ErrRequestInvalid, "management.create")
	}
	secret := data.StrConcat("mcs_", security.Token())
	var item credential
	err := browserWrite(ctx, engine, authority, func(tx *xorm.Session, u *model.User) error {
		var err error
		item, err = createCredential(ctx, tx, u, name, days, secret, address)
		return err
	})
	if err != nil {
		return CredentialView{}, "", apperrors.WithContext(err, "management.credential.create")
	}
	return item.view(), secret, nil
}

// createCredential 在授权的事务中写入凭据及其审计信息
func createCredential(
	ctx context.Context, tx *xorm.Session, u *model.User, name string, days int, secret, address string,
) (credential, error) {
	// 在不延迟与凭据无关的操作的情况下，保留创建限制
	if err := database.LockResource(tx, "management-credential-capacity"); err != nil {
		return credential{}, err
	}

	count, e := tx.Where("revoked_at IS NULL AND expires_at>clock_timestamp()").Count(new(credential))

	if e != nil {
		return credential{}, e
	}

	if count >= 100 {
		return credential{}, apperrors.ErrManagementCredentialLimit
	}

	now, e := database.WallClock(tx)
	if e != nil {
		return credential{}, apperrors.WithContext(e, "management.credential.clock")
	}
	item := credential{
		ID:         data.StrConcat("mc_", security.Token()),
		Name:       name,
		SecretHash: security.Digest(secret),
		Revision:   1,
		CreatedBy:  u.UID,
		CreatedAt:  now,
		ExpiresAt:  now.Add(time.Duration(days) * 24 * time.Hour),
	}

	if _, e = tx.Insert(&item); e != nil {
		return credential{}, e
	}

	e = repository.WriteAudit(ctx, database.TransactionOf(tx),
		repository.AuditRecord(ctx, u.UID, item.ID, auditevent.AdminManagementCredentialCreated, address),
	)
	return item, e
}

// RotateCredential 替换管理凭据密钥并使其之前的令牌失效
func RotateCredential(
	ctx context.Context, engine *xorm.Engine, authority auth.AdministratorAuthority, id, address string,
) (CredentialView, string, error) {
	secret := data.StrConcat("mcs_", security.Token())
	var item credential
	err := browserWrite(ctx, engine, authority, func(tx *xorm.Session, u *model.User) error {
		found, err := tx.Where("id=? AND revoked_at IS NULL AND expires_at>clock_timestamp()", id).ForUpdate().Get(&item)
		if err != nil {
			return err
		}
		if !found {
			return apperrors.ErrResourceNotFound
		}
		now, err := database.WallClock(tx)
		if err != nil {
			return apperrors.WithContext(err, "management.credential.clock")
		}
		if !item.ExpiresAt.After(now) {
			return apperrors.ErrResourceNotFound
		}

		// 在同一笔事务中更换密钥并撤销其令牌
		item.SecretHash = security.Digest(secret)
		item.Revision++
		item.RotatedAt = &now
		if _, err := tx.ID(item.ID).Cols("secret_hash", "revision", "rotated_at").Update(&item); err != nil {
			return err
		}
		if _, err := tx.Table("management_tokens").Where("credential_id=?", item.ID).Delete(); err != nil {
			return err
		}
		record := repository.AuditRecord(ctx, u.UID, item.ID, auditevent.AdminManagementCredentialRotated, address)
		return repository.WriteAudit(ctx, database.TransactionOf(tx), record)
	})
	if err != nil {
		return CredentialView{}, "", apperrors.WithContext(err, "management.credential.rotate")
	}
	return item.view(), secret, nil
}

// RevokeCredential 原子性撤销管理凭据及其令牌
func RevokeCredential(ctx context.Context, engine *xorm.Engine, authority auth.AdministratorAuthority, id, address string) error {
	err := browserWrite(ctx, engine, authority, func(tx *xorm.Session, u *model.User) error {
		affected, err := tx.Table("management_credentials").Where("id=? AND revoked_at IS NULL", id).
			SetExpr("revoked_at", "clock_timestamp()").Incr("revision").Update(map[string]any{})
		if err != nil {
			return err
		}

		// 管理凭据首次撤销后才清理关联访问令牌并记录审计
		if affected == 0 {
			return nil
		}
		if _, err := tx.Table("management_tokens").Where("credential_id=?", id).Delete(); err != nil {
			return err
		}
		record := repository.AuditRecord(ctx, u.UID, id, auditevent.AdminManagementCredentialRevoked, address)
		return repository.WriteAudit(ctx, database.TransactionOf(tx), record)
	})
	return apperrors.WithContext(err, "management.credential.revoke")
}
