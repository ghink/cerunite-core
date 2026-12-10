package oidc

import (
	"context"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"

	"github.com/zitadel/oidc/v3/pkg/op"
	"go.gh.ink/json"
	"xorm.io/xorm"
)

// persistImpersonationGrant 发起一个有边界支持的会话，并原子性消费其票据
func persistImpersonationGrant(
	ctx context.Context, tx *xorm.Session, a, u *model.User, client *model.Client,
	ticket *impersonationTicket, account, admin *model.Session, ip string, now, credentialExpiry time.Time,
) (map[string]any, error) {
	session, seconds, err := createImpersonationSession(tx, u, client, account, admin, ip, now)

	if err != nil {
		return nil, err
	}

	expires := session.ExpiresAt

	// 将受限制的会话和操作者身份与访问凭据绑定
	data := &TokenData{
		ImpersonationID: ticket.ID, ActorUID: a.UID, Subject: u.UID, ClientID: client.ID, Scopes: ticket.Scopes,
		Proof: session.Proof, AMR: session.Proof.AMR(), AuthTime: now, IssuedAt: now, Family: security.Token(), SessionID: session.ID,
		AbsoluteExpiry: expires, AccessTokenSeconds: seconds,
	}
	encoded, err := json.Marshal(data)

	if err != nil {
		return nil, err
	}

	tokenID := security.Token()
	access, err := op.CreateBearerToken(tokenID, u.UID, Provider.Crypto())

	if err != nil {
		return nil, err
	}

	if err = repository.InsertAccessToken(ctx, database.TransactionOf(tx), issuedToken(data, tokenID, encoded, expires)); err != nil {
		return nil, err
	}

	if _, err = tx.Table("impersonation_tickets").Where("id=?", ticket.ID).
		Update(map[string]any{
			"consumed_at":        now.Format(time.RFC3339Nano),
			"session_id":         session.ID,
			"session_expires_at": expires.Format(time.RFC3339Nano),
		}); err != nil {
		return nil, err
	}

	if err = impersonationAudit(tx, ctx, a.UID, u.UID, auditevent.AdminImpersonationRedeemed, ip, ticket); err != nil {
		return nil, err
	}
	if !credentialExpiry.IsZero() && !credentialExpiry.After(time.Now()) {
		return nil, apperrors.ErrImpersonationClient
	}

	return map[string]any{
		"access_token": access, "issued_token_type": accessTokenType, "token_type": "Bearer", "expires_in": seconds,
		"scope": strings.Join(ticket.Scopes, " "),
	}, nil
}

// createImpersonationSession 存储一个由应用和源会话限定的支持会话
func createImpersonationSession(
	tx *xorm.Session, u *model.User, client *model.Client, account, admin *model.Session, ip string, now time.Time,
) (*model.Session, int, error) {
	var err error
	expires := now.Add(time.Duration(min(300, client.AccessTokenSeconds)) * time.Second)

	for _, s := range []*model.Session{account, admin} {
		if s.ExpiresAt.Before(expires) {
			expires = s.ExpiresAt
		}
	}

	seconds := int(expires.Sub(now).Seconds())

	if seconds < 1 {
		return nil, 0, apperrors.WithContext(apperrors.ErrAccessForbidden, "oidc.create_impersonation_session")
	}

	// 将会话生命周期截断为整秒数
	expires = now.Add(time.Duration(seconds) * time.Second)
	session := &model.Session{
		ID: security.Token(), UserID: u.ID, TokenHash: security.Digest(security.Token()), CSRF: security.Token(),
		Audience: "impersonation", Proof: model.NewAuthenticationProof(model.FactorDelegation), AuthTime: now, ExpiresAt: expires, IP: ip,
	}

	if _, err = tx.Insert(session); err != nil {
		return nil, 0, err
	}

	return session, seconds, nil
}
