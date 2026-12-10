package management

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// Principal 标识已认证的管理凭据
type Principal struct {
	// ID 标识已认证的管理凭据
	ID       string
	hash     string
	revision int64
}

// principalKey 在请求上下文中识别经过验证的管理权限
type principalKey struct{}

// PrincipalFromContext 返回当前管理请求所验证的凭据
func PrincipalFromContext(ctx context.Context) *Principal {
	p, _ := ctx.Value(principalKey{}).(*Principal)
	return p
}

// WithMachineAudit 附加经过验证的凭据的公共审计归属
func WithMachineAudit(ctx context.Context, id string) context.Context {
	credential := repository.AuditCredential{ID: id, Actor: data.StrConcat("machine:", id), Kind: repository.AuditManagementCredential}
	return repository.WithAuditCredential(ctx, credential)
}

// requestWriteGrant 明确注册的管理能力
func requestWriteGrant(ctx context.Context) *writeGrant {
	grant, _ := ctx.Value(writeGrantKey{}).(*writeGrant)
	return grant
}

// actorFromContext 将操作分配给其验证的凭据或浏览器账号
func actorFromContext(ctx context.Context, user *model.User) string {
	if p := PrincipalFromContext(ctx); p != nil {
		return data.StrConcat("machine:", p.ID)
	}

	if user != nil {
		return user.UID
	}

	return ""
}

// RecordContext 从验证后的请求元数据以及提供的地址中构建管理审计
func RecordContext(ctx context.Context, user *model.User, target, event, address string) *model.Audit {
	record := repository.AuditRecord(ctx, actorFromContext(ctx, user), target, event, address)

	if p := PrincipalFromContext(ctx); p != nil {
		record.Details = map[string]any{"credential_id": p.ID, "credential_type": "management"}
	}

	return record
}

// liveManagementTokens 只查询令牌和管理凭据都在有效期内的记录
func liveManagementTokens(tx *xorm.Session) *xorm.Session {
	return tx.Table("management_tokens").Alias("t").
		Join("INNER", []string{"management_credentials", "c"}, "c.id=t.credential_id").
		Where("t.expires_at>clock_timestamp() AND c.expires_at>clock_timestamp()")
}

// lockCredentialContext 保留凭据，并在数据库中匹配当前的持有者
func lockCredentialContext(ctx context.Context, tx *xorm.Session) error {
	p := PrincipalFromContext(ctx)

	if p == nil {
		return apperrors.ErrAuthenticationRequired
	}

	var creds []credential

	// 在业务事务中锁定管理凭据并重新核验，写入时使用最新的授权状态
	if err := tx.SQL("SELECT * FROM management_credentials WHERE id=? FOR SHARE", p.ID).Find(&creds); err != nil {
		return err
	}

	if len(creds) != 1 || creds[0].RevokedAt != nil || creds[0].Revision != p.revision {
		return apperrors.ErrAuthenticationRequired
	}

	active, err := liveManagementTokens(tx).
		Where("t.credential_id=? AND t.hash=? AND t.revision=?", p.ID, p.hash, p.revision).Exist()

	if err != nil {
		return err
	}

	if !active {
		return apperrors.ErrAuthenticationRequired
	}

	return nil
}

// AuthoriseWriteContext 在写操作事务中保留路由能力和凭据
func AuthoriseWriteContext(ctx context.Context, tx *xorm.Session) error {
	grant := requestWriteGrant(ctx)
	if grant == nil || !grant.capability.valid() {
		return apperrors.WithContext(apperrors.ErrAccessForbidden, "management.authorise_write")
	}
	if err := lockCredentialContext(ctx, tx); err != nil {
		return err
	}
	grant.locked = true
	return nil
}

// ResolveBearer 验证提供的管理访问令牌与当前数据库权限是否匹配
func ResolveBearer(ctx context.Context, engine *xorm.Engine, token string) (*Principal, error) {
	if !security.ValidPurposeToken(token, security.ManagementTokenPrefix) {
		return nil, apperrors.ErrAuthenticationRequired
	}

	// 用令牌摘要读取凭据及其修订号，后续授权检查继续使用这份身份绑定
	hash := security.Digest(token)
	var tokenRecord struct {
		CredentialID string `xorm:"credential_id"`
		Revision     int64
	}
	found, err := liveManagementTokens(engine.Context(ctx)).Select("t.credential_id,t.revision").
		Where("t.hash=? AND c.revoked_at IS NULL AND c.revision=t.revision", hash).Get(&tokenRecord)
	if err != nil {
		return nil, apperrors.WithContext(err, "management.bearer.read")
	}
	if !found {
		return nil, apperrors.ErrAuthenticationRequired
	}

	p := &Principal{ID: tokenRecord.CredentialID, hash: hash, revision: tokenRecord.Revision}
	if allowed, err := cache.Allow(ctx, "management-api-client", p.ID, 240, time.Minute); err != nil {
		return nil, err
	} else if !allowed {
		return nil, apperrors.ErrRequestRateLimited
	}
	return p, nil
}

// WithPrincipal 绑定验证的管理权限及其公共审计归属
func WithPrincipal(ctx context.Context, principal *Principal) context.Context {
	return WithMachineAudit(context.WithValue(ctx, principalKey{}, principal), principal.ID)
}

// AuditRead 重新验证已认证的凭据，并记录完成的管理读取操作
func AuditRead(ctx context.Context, engine *xorm.Engine, address string) error {
	return database.Transact(ctx, engine, func(tx *xorm.Session) error {
		if err := lockCredentialContext(ctx, tx); err != nil {
			return err
		}
		record := RecordContext(ctx, nil, "", auditevent.ManagementRead, address)

		// 将此次管理端读取关联到当前凭据，供审计记录追溯访问主体
		return repository.WriteAudit(ctx, database.TransactionOf(tx), record)
	})
}

// DeclareWrite 在请求进入处理程序之前绑定已注册的管理能力
func DeclareWrite(ctx context.Context, capability WriteCapability) (context.Context, error) {
	if !capability.valid() {
		return ctx, apperrors.WithContext(apperrors.ErrInternal, "management.write")
	}
	return context.WithValue(ctx, writeGrantKey{}, &writeGrant{capability: capability}), nil
}

// VerifyWrite 确认在其事务中使用了该能力进行变更
func VerifyWrite(ctx context.Context) error {
	if grant := requestWriteGrant(ctx); grant == nil || !grant.locked {
		return apperrors.WithContext(apperrors.ErrInternal, "management.write.verify")
	}
	return nil
}

// DelegationRevisionContext 从验证的请求中返回已锁定的管理版本
func DelegationRevisionContext(ctx context.Context) (int64, error) {
	p := PrincipalFromContext(ctx)
	grant := requestWriteGrant(ctx)

	if p == nil || grant == nil || grant.capability != StartPlatformAuthorisation || !grant.locked {
		return 0, apperrors.WithContext(apperrors.ErrAccessForbidden, "management.delegation_revision")
	}

	return p.revision, nil
}

// LockDelegated 验证与存储平台意图相关联的管理权限
func LockDelegated(tx *xorm.Session, id string, revision int64) error {
	// 先核验此用途对应的令牌前缀、编码和长度
	if !security.ValidPurposeToken(id, "mc_") || revision < 1 {
		return apperrors.WithContext(apperrors.ErrAccessForbidden, "management.lock_delegated")
	}

	var items []credential

	if err := tx.SQL("SELECT * FROM management_credentials WHERE id=? FOR SHARE", id).Find(&items); err != nil {
		return err
	}

	now, err := database.WallClock(tx)
	if err != nil {
		return apperrors.WithContext(err, "management.lock_delegated.clock")
	}
	if len(items) != 1 || items[0].RevokedAt != nil || items[0].Revision != revision || !items[0].ExpiresAt.After(now) {
		return apperrors.ErrAuthenticationRequired
	}

	return nil
}
