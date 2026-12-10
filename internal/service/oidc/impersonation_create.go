package oidc

import (
	"context"
	"slices"
	"strings"
	"time"
	"unicode"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/protocol/oidcscope"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"

	"xorm.io/xorm"
)

// ImpersonationInput 包含支持工单的应用、凭证以及记录的原因
type ImpersonationInput struct {
	// ClientID 选择允许兑换票证的应用
	ClientID string
	// Scopes 列出请求的身份范围
	Scopes []string
	// Challenge 将票据兑换与发起的凭证绑定
	Challenge string
	// Reason 记录管理员提供的支持原因
	Reason string
}

// ImpersonationCreated 返回公共票证及其一次性兑换凭据
type ImpersonationCreated struct {
	// Ticket 描述了所创建的授权信息
	Ticket ImpersonationView `json:"impersonation"`
	// SubjectToken 这是应用可以兑换的一次性凭据
	SubjectToken string `json:"subject_token"`
	// SubjectTokenType 指定凭据的交换协议
	SubjectTokenType string `json:"subject_token_type"`
	// ExpiresIn 以秒为单位给出剩余的票证有效期
	ExpiresIn int `json:"expires_in"`
}

// impersonationAuthority 持有被锁定的操作者、主体、应用和源会话
type impersonationAuthority struct {
	actor   *model.User
	subject *model.User
	client  *model.Client
	account *model.Session
	admin   *model.Session
}

// IssueImpersonationTicket 由管理员最初的浏览器权限授权，提交一个有界工单
func IssueImpersonationTicket(
	ctx context.Context, engine *xorm.Engine, browser auth.AdministratorAuthority, subject, address string, in ImpersonationInput,
) (ImpersonationCreated, error) {
	in.Reason = strings.TrimSpace(in.Reason)
	if len([]rune(in.Reason)) < 1 || len([]rune(in.Reason)) > 500 || strings.IndexFunc(in.Reason, unicode.IsControl) >= 0 ||
		len(in.Scopes) < 1 || len(in.Scopes) > 5 {
		return ImpersonationCreated{}, apperrors.WithContext(apperrors.ErrRequestInvalid, "oidc.create_impersonation")
	}
	if in.Challenge != "" && !validEncodedProof(in.Challenge) {
		return ImpersonationCreated{}, apperrors.WithContext(apperrors.ErrRequestInvalid, "oidc.create_impersonation")
	}

	var ticket *impersonationTicket
	var raw string
	err := database.Transact(ctx, engine, func(tx *xorm.Session) error {
		// 在生成票据之前，重新检查所有源权限
		authority, err := lockImpersonationCreation(tx, in, browser, subject)
		if err != nil {
			return err
		}
		ticket, raw, err = prepareImpersonationTicket(in, authority)
		if err != nil {
			return err
		}
		if _, err = tx.Insert(ticket); err != nil {
			return err
		}

		if err = impersonationAudit(tx, ctx, authority.actor.UID, authority.subject.UID,
			auditevent.AdminImpersonationCreated, address, ticket); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return ImpersonationCreated{}, err
	}
	return ImpersonationCreated{
		Ticket: impersonationView(ticket), SubjectToken: raw, SubjectTokenType: impersonationSubjectType,
		ExpiresIn: int(time.Until(ticket.ExpiresAt).Seconds()),
	}, nil
}

// lockImpersonationCreation 重新验证管理员权限和所请求的应用
func lockImpersonationCreation(
	tx *xorm.Session, in ImpersonationInput, browser auth.AdministratorAuthority, subject string,
) (*impersonationAuthority, error) {
	cachedActor := browser.User
	if cachedActor == nil {
		return nil, browser.Validate()
	}
	a, u, err := impersonationUsers(tx, cachedActor.UID, subject)
	if err != nil {
		return nil, err
	}

	// 对照账号当前的认证状态，判断先前取得的身份凭据是否仍然有效
	if u.Disabled || u.Admin || a.ID == u.ID || auth.AuthStamp(a) != auth.AuthStamp(cachedActor) {
		return nil, apperrors.WithContext(apperrors.ErrAccessForbidden, "oidc.lock_impersonation_creation")
	}

	var client model.Client
	if ok, e := tx.SQL("SELECT * FROM oidc_clients WHERE id=? FOR SHARE", in.ClientID).Get(&client); e != nil {
		return nil, e
	} else if !ok || client.Disabled || !client.AllowImpersonation {
		return nil, apperrors.WithContext(apperrors.ErrAccessForbidden, "oidc.lock_impersonation_creation")
	}
	if client.Kind == "public" && !validEncodedProof(in.Challenge) {
		return nil, apperrors.WithContext(apperrors.ErrRequestInvalid, "oidc.lock_impersonation_creation")
	}
	if err := validateImpersonationScopes(in.Scopes, &client); err != nil {
		return nil, err
	}

	accountSource, adminSource, err := browser.Sessions(tx, a)
	if err != nil {
		return nil, err
	}
	return &impersonationAuthority{actor: a, subject: u, client: &client, account: accountSource, admin: adminSource}, nil
}

// validateImpersonationScopes 检查允许的非刷新身份作用域
func validateImpersonationScopes(scopes []string, client *model.Client) error {
	seen := map[string]bool{}
	for _, scope := range scopes {
		if !oidcscope.Valid(scope, false) ||
			!slices.Contains(client.AllowedScopes, scope) || seen[scope] {
			return apperrors.WithContext(apperrors.ErrRequestInvalid, "oidc.validate_impersonation_scopes")
		}
		seen[scope] = true
	}
	if !seen["openid"] {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "oidc.validate_impersonation_scopes")
	}
	return nil
}

// prepareImpersonationTicket 限制票据的生命周期，并绑定已锁定的权限快照
func prepareImpersonationTicket(in ImpersonationInput, authority *impersonationAuthority) (*impersonationTicket, string, error) {
	now := time.Now().UTC()
	expires := now.Add(10 * time.Minute)

	// 票据到期时间还受管理员近期认证窗口和会话有效期限制，取最早的截止时间
	if recentUntil := authority.admin.AuthTime.Add(10 * time.Minute); recentUntil.Before(expires) {
		expires = recentUntil
	}
	for _, s := range []*model.Session{authority.account, authority.admin} {
		if s.ExpiresAt.Before(expires) {
			expires = s.ExpiresAt
		}
	}
	if expires.Sub(now) < time.Second {
		return nil, "", apperrors.WithContext(apperrors.ErrAccessForbidden, "oidc.prepare_impersonation_ticket")
	}

	stamp, err := impersonationClientStamp(authority.client)
	if err != nil {
		return nil, "", err
	}
	raw := security.Token()
	ticket := &impersonationTicket{
		ID: security.Token(), TokenHash: security.Digest(raw), Subject: authority.subject.UID, Actor: authority.actor.UID,
		ClientID: authority.client.ID, ActorStamp: auth.AuthStamp(authority.actor), SubjectStamp: auth.AuthStamp(authority.subject),
		ClientStamp: stamp, AccountSessionID: authority.account.ID,
		AdminSessionID: authority.admin.ID, Scopes: in.Scopes, Challenge: in.Challenge, Reason: in.Reason, CreatedAt: now,
		ExpiresAt: expires,
	}
	return ticket, raw, nil
}
