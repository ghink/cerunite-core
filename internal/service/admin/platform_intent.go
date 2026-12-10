package admin

import (
	"context"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"
	"git.ghink.net/ghink/cerunite-core/internal/service/management"
	"xorm.io/xorm"
)

// PlatformDelegation 将平台启动和返回操作绑定到他们的数据库中
type PlatformDelegation struct {
	engine *xorm.Engine
}

// NewPlatformDelegation 为实例构建委托平台操作
func NewPlatformDelegation(engine *xorm.Engine) PlatformDelegation {
	return PlatformDelegation{engine: engine}
}

// platformIntentAction 在已验证的权限下执行操作，并对行进行锁定
type platformIntentAction func(*xorm.Session, *platformAuthorisation, *identity.Connection, *model.User) error

// withPlatformIntent 锁定并执行操作以授权平台使用
func (delegation PlatformDelegation) withPlatformIntent(ctx context.Context, platform, state string, claimed bool, action platformIntentAction) error {
	// 在获取资源权限锁之前，拒绝过期或重放过的意图证据
	var preflight platformAuthorisation
	read := delegation.engine.Context(ctx)
	exists, err := read.ID(security.Digest(state)).Where("expires_at>clock_timestamp()").Get(&preflight)
	read.Close()
	if err != nil {
		return apperrors.WithContext(err, "admin.platform.intent.preflight")
	}
	if !exists || !preflight.validAuthority() || (preflight.UsedAt != nil) != claimed {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "admin.with_platform_intent")
	}

	err = database.Transact(ctx, delegation.engine, func(tx *xorm.Session) error {
		var initial platformAuthorisation
		ok, err := tx.ID(preflight.Hash).Get(&initial)
		if err != nil {
			return resourceFailure(err, "admin.platform.intent.load", preflight.ConnectionID)
		}
		if !ok || !initial.validAuthority() {
			return apperrors.WithContext(apperrors.ErrRequestInvalid, "admin.with_platform_intent")
		}
		operator, err := lockPlatformOperator(tx, &initial)
		if err != nil {
			return err
		}
		intent, conn, err := lockPlatformIntent(tx, &initial, platform, claimed)
		if err != nil {
			return err
		}
		return action(tx, intent, conn, operator)
	})
	return resourceFailure(err, "admin.platform.intent.apply", preflight.ConnectionID)
}

// lockPlatformOperator 验证与意图相关的账号或机器权限
func lockPlatformOperator(tx *xorm.Session, initial *platformAuthorisation) (*model.User, error) {
	if initial.ManagementCredentialID != "" {
		return nil, management.LockDelegated(tx, initial.ManagementCredentialID, *initial.ManagementRevision)
	}

	var users []model.User

	if err := tx.SQL("SELECT * FROM users WHERE id=? FOR SHARE", initial.ActorID).Find(&users); err != nil {
		return nil, err
	}

	// 对照账号当前的认证状态，判断先前取得的身份凭据是否仍然有效
	if len(users) != 1 || !users[0].Admin || users[0].Disabled || auth.AuthStamp(&users[0]) != initial.AuthStamp {
		return nil, apperrors.WithContext(apperrors.ErrAccessForbidden, "admin.lock_platform_operator")
	}

	if _, _, err := auth.LockAdministratorSessionPair(tx, initial.ActorID, initial.AccountSessionID, initial.SessionID, false); err != nil {
		return nil, err
	}

	return &users[0], nil
}

// lockPlatformIntent 重新检查行锁定下的声明状态、权限修订和平台撤销
func lockPlatformIntent(
	tx *xorm.Session, initial *platformAuthorisation, platform string, claimed bool,
) (*platformAuthorisation, *identity.Connection, error) {
	conn, err := lockedConnection(tx, initial.ConnectionID)
	if err != nil {
		return nil, nil, err
	}
	var intents []platformAuthorisation
	if err := tx.Where("hash=?", initial.Hash).ForUpdate().Find(&intents); err != nil {
		return nil, nil, err
	}
	if len(intents) != 1 {
		return nil, nil, apperrors.WithContext(apperrors.ErrRequestInvalid, "admin.lock_platform_intent")
	}
	intent := &intents[0]
	now, err := database.WallClock(tx)
	if err != nil {
		return nil, nil, apperrors.WithResourceID(apperrors.WithContext(err, "admin.platform.intent.clock"), conn.ID)
	}
	if (intent.UsedAt != nil) != claimed || !intent.ExpiresAt.After(now) ||
		intent.AuthorityEpoch != conn.AuthorityEpoch || conn.Platform != platform || (conn.Status != "pending" && conn.Status != "revoked") {
		return nil, nil, apperrors.WithContext(apperrors.ErrRequestInvalid, "admin.lock_platform_intent")
	}

	// 在组件锁定排除并发事件存储时，检查撤销证据
	revoked, err := tx.Table("platform_revocations").
		Where("platform=? AND component_app_id=? AND app_id=?", platform, conn.ComponentAppID, conn.AppID).
		Where("revoked_at>=date_trunc('second',?::timestamptz)", intent.CreatedAt).Exist()
	if err != nil {
		return nil, nil, err
	}
	if revoked {
		return nil, nil, apperrors.WithContext(apperrors.ErrAccessForbidden, "admin.lock_platform_intent")
	}
	return intent, conn, nil
}
