package admin

import (
	"context"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// ReceivePlatformGrant 验证意图，交换代码并保存验证后的授权信息
func (delegation PlatformDelegation) ReceivePlatformGrant(ctx context.Context, input identity.DelegatedPlatformGrant) (identity.DelegationSubject, error) {
	claim, err := delegation.claimPlatformGrant(ctx, input.Platform, input.State)
	subject := delegationSubject(&claim.connection, claim.actor)
	if err != nil {
		return subject, resourceFailure(err, "admin.platform.claim", subject.ConnectionID)
	}
	grant, err := claim.provider.Exchange(ctx, input.Code)
	if err != nil {
		return subject, resourceFailure(err, "admin.platform.exchange", subject.ConnectionID)
	}
	if grant == nil || grant.AppID != claim.connection.AppID {
		return subject, apperrors.ErrPlatformRejected
	}
	sealed, err := identity.SealConnectionGrant(&claim.connection, grant)
	if err != nil {
		return subject, resourceFailure(err, "admin.platform.seal", subject.ConnectionID)
	}
	return subject, apperrors.WithContext(delegation.savePlatformGrant(ctx, input.Platform, input.State, sealed, input.Address), "admin.platform.persist")
}

// delegationSubject 为平台委托分配安全的显示和审计数据
func delegationSubject(conn *identity.Connection, actor string) identity.DelegationSubject {
	return identity.DelegationSubject{
		ConnectionID: conn.ID, ClientID: conn.ClientID, Actor: actor, Name: conn.Name, AppID: conn.AppID,
	}
}

// platformGrantClaim 保留用于平台代码交换的权限和连接快照
type platformGrantClaim struct {
	connection identity.Connection
	actor      string
	provider   platformOperator
}

// claimPlatformGrant 在外部代码交换之前，先消耗一个可用的意图
func (delegation PlatformDelegation) claimPlatformGrant(ctx context.Context, platform, state string) (platformGrantClaim, error) {
	var claim platformGrantClaim
	err := delegation.withPlatformIntent(ctx, platform, state, false, func(
		tx *xorm.Session, intent *platformAuthorisation, conn *identity.Connection, u *model.User,
	) error {
		claim.connection, claim.actor = *conn, platformIntentActor(intent, u)
		var err error
		claim.provider, err = connectionOperator(tx, conn)
		if err != nil {
			return err
		}
		_, err = tx.Table("platform_authorisations").Where("hash=?", intent.Hash).
			SetExpr("used_at", "now()").Update(map[string]any{})
		return apperrors.WithResourceID(apperrors.WithContext(err, "admin.platform.claim.write"), conn.ID)
	})
	return claim, err
}

// savePlatformGrant 在重新检查委托权限后，存储经过验证的授权信息及其审计事件
func (delegation PlatformDelegation) savePlatformGrant(ctx context.Context, platform, state, sealed, address string) error {
	return delegation.withPlatformIntent(ctx, platform, state, true, func(
		tx *xorm.Session, intent *platformAuthorisation, conn *identity.Connection, u *model.User,
	) error {
		if _, err := connectionOperator(tx, conn); err != nil {
			return err
		}
		if _, err := tx.Table("platform_connections").Where("id=?", conn.ID).
			SetExpr("authorised_at", "now()").Incr("authority_epoch").
			SetExpr("last_checked_at", "now()").SetExpr("updated_at", "now()").
			Update(map[string]any{
				"status":             "authorized",
				"sealed_credentials": sealed,
				"grant_started_at":   intent.CreatedAt,
				"last_check_result":  "valid",
			}); err != nil {
			return apperrors.WithResourceID(apperrors.WithContext(err, "admin.platform.grant.write"), conn.ID)
		}

		// 平台授权已保存后清理同一连接的待处理意图，并记录本次授权归属
		if _, err := tx.Where("connection_id=?", conn.ID).Delete(new(platformAuthorisation)); err != nil {
			return apperrors.WithResourceID(apperrors.WithContext(err, "admin.platform.intents.clear"), conn.ID)
		}

		audit := repository.AuditRecord(ctx, platformIntentActor(intent, u), conn.ID, auditevent.IdentityPlatformAuthorised, address)
		if intent.ManagementCredentialID != "" {
			audit.Details = map[string]any{"credential_id": intent.ManagementCredentialID, "credential_type": "management", "delegated": true}
		}
		audit.ClientID = conn.ClientID
		err := repository.WriteAudit(ctx, database.TransactionOf(tx), audit)
		return apperrors.WithResourceID(apperrors.WithContext(err, "admin.platform.grant.audit"), conn.ID)
	})
}

// validAuthority 验证预期的平台权限和应用标识符
func (intent *platformAuthorisation) validAuthority() bool {
	if intent.ManagementCredentialID != "" {
		return intent.ManagementRevision != nil && *intent.ManagementRevision > 0 && intent.ActorID == "" &&
			intent.SessionID == "" && intent.AccountSessionID == "" && intent.AuthStamp == ""
	}
	return intent.ManagementRevision == nil && intent.ActorID != "" && intent.SessionID != "" && intent.AccountSessionID != ""
}

// platformIntentActor 返回平台授权意图的账号或机器操作者
func platformIntentActor(intent *platformAuthorisation, u *model.User) string {
	if intent.ManagementCredentialID != "" {
		return data.StrConcat("machine:", intent.ManagementCredentialID)
	}
	if u != nil {
		return u.UID
	}
	return ""
}
