package oidc

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	"go.gh.ink/json"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"

	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"xorm.io/xorm"
)

const impersonationGrant = "urn:ietf:params:oauth:grant-type:token-exchange"
const impersonationSubjectType = "urn:cerunite:token-type:impersonation_token"
const accessTokenType = "urn:ietf:params:oauth:token-type:access_token"

type impersonationTicket struct {
	ID               string     `xorm:"pk 'id'" json:"id"`
	TokenHash        string     `xorm:"'token_hash'" json:"-"`
	Subject          string     `json:"subject"`
	Actor            string     `json:"actor"`
	ClientID         string     `xorm:"'client_id'" json:"client_id"`
	ActorStamp       string     `xorm:"'actor_stamp'" json:"-"`
	SubjectStamp     string     `xorm:"'subject_stamp'" json:"-"`
	ClientStamp      string     `xorm:"'client_stamp'" json:"-"`
	AccountSessionID string     `xorm:"'account_session_id'" json:"-"`
	AdminSessionID   string     `xorm:"'admin_session_id'" json:"-"`
	Scopes           []string   `xorm:"jsonb 'scopes'" json:"scopes"`
	Challenge        string     `json:"-"`
	Reason           string     `json:"reason"`
	CreatedAt        time.Time  `xorm:"timestampz 'created_at'" json:"created_at"`
	ExpiresAt        time.Time  `xorm:"timestampz 'expires_at'" json:"expires_at"`
	ConsumedAt       *time.Time `xorm:"timestampz 'consumed_at'" json:"consumed_at"`
	RevokedAt        *time.Time `xorm:"timestampz 'revoked_at'" json:"revoked_at"`
	SessionID        string     `xorm:"'session_id'" json:"session_id"`
	SessionExpiresAt *time.Time `xorm:"timestampz 'session_expires_at'" json:"session_expires_at"`
}

// TableName 返回数据库表名
func (impersonationTicket) TableName() string { return "impersonation_tickets" }

// impersonationClientStamp 对绑定到冒充票证的应用设置进行哈希处理
func impersonationClientStamp(c *model.Client) (string, error) {
	b, _ := json.Marshal([]any{"impersonation-client/v3", c.GrantAuthority(), c.DeviceVersion})
	return security.MAC(string(b))
}

// matchesImpersonationClientStamp 接受当前和之前发布的策略标记
func matchesImpersonationClientStamp(c *model.Client, stamp string) (bool, error) {
	current, err := impersonationClientStamp(c)
	if err != nil || security.Equal(stamp, current) {
		return err == nil, err
	}
	previous, err := previousImpersonationClientStamp(c, c.SecretHash)
	if err != nil || security.Equal(stamp, previous) {
		return err == nil, err
	}
	if c.PreviousSecretHash == "" {
		return false, nil
	}
	previous, err = previousImpersonationClientStamp(c, c.PreviousSecretHash)
	return err == nil && security.Equal(stamp, previous), err
}

// previousImpersonationClientStamp 重建存储在早期票据中的与凭据相关的投影信息
func previousImpersonationClientStamp(c *model.Client, hash string) (string, error) {
	projection := struct {
		ID              string `json:"id"`
		Kind            string `json:"kind"`
		ApplicationType string `json:"application_type"`
		Dynamic         bool   `json:"dynamic"`
		SecretHash      string `json:"secret_hash"`
		model.ClientAuthority
	}{ID: c.ID, Kind: c.Kind, ApplicationType: c.ApplicationType, Dynamic: c.Dynamic, SecretHash: hash, ClientAuthority: c.GrantAuthority()}
	encoded, _ := json.Marshal([]any{"impersonation-client/v2", projection, c.DeviceVersion})
	return security.MAC(string(encoded))
}

// impersonationUsers 按标识符顺序锁定模拟操作者和主体账号
func impersonationUsers(tx *xorm.Session, actor, subject string) (*model.User, *model.User, error) {
	var users []model.User

	// 按固定的记录顺序锁定操作者与目标账号，再按各自的 UID 分配角色
	if err := tx.SQL("SELECT * FROM users WHERE uid=? OR uid=? ORDER BY id FOR SHARE", actor, subject).Find(&users); err != nil {
		return nil, nil, err
	}
	var a, u *model.User
	for i := range users {
		if users[i].UID == actor {
			a = &users[i]
		}
		if users[i].UID == subject {
			u = &users[i]
		}
	}
	if a == nil || u == nil || a.Disabled || !a.Admin {
		return nil, nil, apperrors.WithContext(apperrors.ErrAccessForbidden, "oidc.impersonation_users")
	}
	return a, u, nil
}

// impersonationAudit 构建并插入冒充审计记录
func impersonationAudit(tx *xorm.Session, ctx context.Context, actor, target, event, ip string, ticket *impersonationTicket) error {
	r := repository.AuditRecord(ctx, actor, target, event, ip)
	r.ClientID = ticket.ClientID
	r.Details = map[string]any{"impersonation_id": ticket.ID, "operator": ticket.Actor, "reason": ticket.Reason, "scopes": ticket.Scopes}
	_, err := tx.Insert(r)
	return err
}

// revokeImpersonationCredentials 标记票据已被撤销，并移除其衍生的会话权限
func revokeImpersonationCredentials(ctx context.Context, tx *xorm.Session, ticket *impersonationTicket) error {
	if _, err := tx.Table("impersonation_tickets").Where("id=?", ticket.ID).
		SetExpr("revoked_at", "clock_timestamp()").Update(map[string]any{}); err != nil {
		return err
	}
	if ticket.SessionID != "" {
		scope := repository.TokenGrantScope{SessionID: &ticket.SessionID, AccessOnly: true, IncludeRevoked: true}
		if _, err := repository.RevokeTokenGrants(ctx, database.TransactionOf(tx), scope); err != nil {
			return err
		}
		if _, err := tx.Table("sessions").Where("id=? AND audience='impersonation'", ticket.SessionID).
			Delete(); err != nil {
			return err
		}
	}
	return nil
}

// redeemImpersonation 锁定并重新验证操作者、主体、客户端和票据
func redeemImpersonation(ctx context.Context, clientID, secret string, basic bool, raw, verifier, ip string) (map[string]any, error) {
	hint, err := impersonationHint(ctx, clientID, secret, basic, raw, verifier)
	if err != nil {
		return nil, err
	}

	var response map[string]any
	err = database.Transact(ctx, database.ForContext(ctx), func(tx *xorm.Session) error {
		var err error
		response, err = issueVerifiedImpersonation(ctx, tx, hint, clientID, secret, basic, verifier, ip)
		return err
	})
	if err != nil {
		return nil, err
	}
	return response, nil
}

// issueVerifiedImpersonation 在颁发令牌之前，会重新检查客户端密钥、操作者权限和票据
func issueVerifiedImpersonation(
	ctx context.Context, tx *xorm.Session, hint *impersonationTicket, clientID, secret string, basic bool, verifier, ip string,
) (map[string]any, error) {
	// 在会话和票据之前锁定账号和应用
	a, u, err := impersonationUsers(tx, hint.Actor, hint.Subject)
	if err != nil {
		return nil, err
	}
	if u.Disabled || u.Admin || a.ID == u.ID {
		return nil, apperrors.WithContext(apperrors.ErrAccessForbidden, "oidc.redeem_impersonation")
	}
	var client model.Client
	if ok, e := tx.SQL("SELECT * FROM oidc_clients WHERE id=? FOR SHARE", clientID).Get(&client); e != nil {
		return nil, e
	} else if !ok || client.Disabled || !client.AllowImpersonation {
		return nil, apperrors.WithContext(apperrors.ErrAccessForbidden, "oidc.redeem_impersonation")
	}

	if snapshot := protocolState(ctx).client; snapshot != nil {
		snapshot.ID = clientID
	}

	account, admin, err := auth.LockAdministratorSessionPair(tx, a.ID, hint.AccountSessionID, hint.AdminSessionID, true)
	if err != nil {
		return nil, err
	}

	var ticket impersonationTicket
	if ok, e := tx.Where("id=?", hint.ID).ForUpdate().Get(&ticket); e != nil {
		return nil, e
	} else if !ok {
		return nil, apperrors.WithContext(apperrors.ErrAccessForbidden, "oidc.redeem_impersonation")
	}
	now := time.Now().UTC()
	credentialExpiry, err := impersonationSecret(&client, secret, basic, now)
	if err != nil {
		return nil, err
	}
	if err = validateImpersonationTicket(&ticket, &client, a, u, verifier, now); err != nil {
		return nil, err
	}
	return persistImpersonationGrant(ctx, tx, a, u, &client, &ticket, account, admin, ip, now, credentialExpiry)
}

// impersonationSecret 验证选定的公共或机密支持客户端
func impersonationSecret(client *model.Client, secret string, basic bool, now time.Time) (time.Time, error) {
	if client.Kind == "public" && !basic {
		return time.Time{}, nil
	}
	if deadline, valid := client.MatchSecret(security.Digest(secret), now); basic && valid {
		return deadline, nil
	}
	return time.Time{}, apperrors.ErrImpersonationClient
}

// validateImpersonationTicket 验证已锁定的票据生命周期、权限标记和凭证
func validateImpersonationTicket(
	ticket *impersonationTicket, client *model.Client, a, u *model.User, verifier string, now time.Time,
) error {
	matches, err := matchesImpersonationClientStamp(client, ticket.ClientStamp)
	if err != nil {
		return err
	}
	if ticket.ClientID != client.ID || ticket.ConsumedAt != nil || ticket.RevokedAt != nil || !ticket.ExpiresAt.After(now) ||
		!matches ||
		!security.Equal(ticket.ActorStamp, auth.AuthStamp(a)) || !security.Equal(ticket.SubjectStamp, auth.AuthStamp(u)) {
		return apperrors.WithContext(apperrors.ErrAccessForbidden, "oidc.validate_impersonation_ticket")
	}
	if ticket.Challenge != "" {
		if !matchesS256Proof(verifier, ticket.Challenge) {
			return apperrors.WithContext(apperrors.ErrAccessForbidden, "oidc.validate_impersonation_ticket")
		}
	} else if client.Kind == "public" || verifier != "" {
		return apperrors.WithContext(apperrors.ErrAccessForbidden, "oidc.validate_impersonation_ticket")
	}
	return nil
}

// impersonationHint 验证客户端凭证并读取用于冒充票据的锁定密钥
func impersonationHint(ctx context.Context, clientID, secret string, basic bool, raw, verifier string) (*impersonationTicket, error) {
	// 读取后续锁定验证所需的密钥
	var hint impersonationTicket
	if ok, err := database.ForContext(ctx).Context(ctx).Where("token_hash=?", security.Digest(raw)).Get(&hint); err != nil {
		return nil, err
	} else if !ok {
		return nil, apperrors.WithContext(apperrors.ErrAccessForbidden, "oidc.impersonation_hint")
	}

	// 在兑换前验证客户端和凭证信息
	var before model.Client
	found, err := database.ForContext(ctx).Context(ctx).ID(clientID).Get(&before)
	if err != nil {
		return nil, err
	}
	if !found || before.Disabled || !before.AllowImpersonation || hint.ClientID != clientID ||
		hint.ConsumedAt != nil || hint.RevokedAt != nil || !hint.ExpiresAt.After(time.Now()) {
		return nil, apperrors.WithContext(apperrors.ErrAccessForbidden, "oidc.impersonation_hint")
	}
	if _, err := impersonationSecret(&before, secret, basic, time.Now()); err != nil {
		return nil, err
	}

	if hint.Challenge != "" {
		if !matchesS256Proof(verifier, hint.Challenge) {
			return nil, apperrors.WithContext(apperrors.ErrAccessForbidden, "oidc.impersonation_hint")
		}
	} else if before.Kind == "public" || verifier != "" {
		return nil, apperrors.WithContext(apperrors.ErrAccessForbidden, "oidc.impersonation_hint")
	}
	return &hint, nil
}

// checkImpersonationAccess 验证模拟票据和源会话是否仍然有效
func checkImpersonationAccess(ctx context.Context, t *TokenData) error {
	if t.ImpersonationID == "" || t.ActorUID == "" || t.NativeConnectionID != "" {
		return protocol.ErrInvalidGrant()
	}

	return database.Transact(ctx, database.ForContext(ctx), func(tx *xorm.Session) error {
		// 锁定账号及应用安全快照
		a, u, err := impersonationUsers(tx, t.ActorUID, t.Subject)
		if err != nil {
			return impersonationGrantFailure(err, "oidc.impersonation.accounts")
		}
		var client model.Client
		if ok, e := tx.SQL("SELECT * FROM oidc_clients WHERE id=? FOR SHARE", t.ClientID).Get(&client); e != nil {
			return impersonationGrantFailure(e, "oidc.impersonation.application")
		} else if !ok {
			return protocol.ErrInvalidGrant()
		}

		var ticket impersonationTicket
		if ok, e := tx.Where(
			"id=? AND actor=? AND subject=? AND client_id=? AND session_id=? AND consumed_at IS NOT NULL AND revoked_at IS NULL",
			t.ImpersonationID, a.UID, u.UID, client.ID, t.SessionID,
		).Get(&ticket); e != nil {
			return impersonationGrantFailure(e, "oidc.impersonation.ticket")
		} else if !ok {
			return protocol.ErrInvalidGrant()
		}

		matches, err := matchesImpersonationClientStamp(&client, ticket.ClientStamp)
		if err != nil {
			return impersonationGrantFailure(err, "oidc.impersonation.stamp")
		}
		if u.Disabled || u.Admin || client.Disabled || !client.AllowImpersonation ||
			!security.Equal(ticket.ActorStamp, auth.AuthStamp(a)) || !security.Equal(ticket.SubjectStamp, auth.AuthStamp(u)) ||
			!matches {
			return protocol.ErrInvalidGrant()
		}

		if _, _, err = auth.LockAdministratorSessionPair(tx, a.ID, ticket.AccountSessionID, ticket.AdminSessionID, false); err != nil {
			return impersonationGrantFailure(err, "oidc.impersonation.sources")
		}

		// 在源锁定后重新检查票证撤销和派生会话的有效性
		live, err := tx.Where("id=? AND revoked_at IS NULL", ticket.ID).Exist(new(impersonationTicket))
		if err != nil {
			return impersonationGrantFailure(err, "oidc.impersonation.revocation")
		}
		if !live {
			return protocol.ErrInvalidGrant()
		}
		live, err = tx.Where("id=? AND user_id=? AND audience='impersonation' AND expires_at>clock_timestamp()", t.SessionID, u.ID).Exist(new(model.Session))
		if err != nil {
			return impersonationGrantFailure(err, "oidc.impersonation.session")
		}
		if !live {
			return protocol.ErrInvalidGrant()
		}
		return nil
	})
}
