package oidc

import (
	"context"
	"slices"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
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

// persistDeviceGrant 颁发设备凭据，并在调用者事务中消耗已授权的凭据
func persistDeviceGrant(
	ctx context.Context, tx *xorm.Session, data *TokenData, u *model.User, client *model.Client,
	source *model.Session, d *deviceAuthorisation, ip, ua string,
) (map[string]any, error) {
	now, e := database.WallClock(tx)
	if e != nil {
		return nil, storageFailure(e, "oidc.device.issue.clock")
	}
	data.IssuedAt = now
	session, e := createDeviceSession(ctx, tx, data, u, client, source, ip, ua, now)
	if e != nil {
		return nil, e
	}
	response, e := issueDeviceTokens(ctx, tx, data, u, client, d, session, now)
	if e != nil {
		return nil, e
	}
	expires := session.ExpiresAt

	// 在凭据事务中消耗仍然有效的授权
	n, e := tx.Table("oidc_device_authorisations").
		Where("id=? AND expires_at>clock_timestamp()", d.ID).
		Update(map[string]any{
			"status":             "consumed",
			"session_id":         session.ID,
			"session_expires_at": expires.Format(time.RFC3339Nano),
		})
	if e != nil {
		return nil, e
	}

	// 设备授权在更新时仍须有效，等待期间已过期就结束兑换
	if n != 1 {
		return nil, apperrors.ErrOAuthExpiredToken
	}

	record := repository.AuditRecord(ctx, u.UID, client.ID, auditevent.OIDCDeviceRedeemed, ip)
	record.ClientID = client.ID
	if e = repository.WriteAudit(ctx, database.TransactionOf(tx), record); e != nil {
		return nil, e
	}
	return response, nil
}

// createDeviceSession 存储设备会话并绑定其依赖方令牌族
func createDeviceSession(
	ctx context.Context, tx *xorm.Session, data *TokenData, u *model.User, client *model.Client,
	source *model.Session, ip, ua string, now time.Time,
) (*model.Session, error) {
	var e error
	expires := now.Add(time.Duration(client.RefreshTokenDays) * 24 * time.Hour)
	data.SupportAuthority = supportAuthority(source)

	if !data.SupportExpiresAt.IsZero() {
		if e = validateSupportAuthority(data, u); e != nil {
			return nil, e
		}

		expires = minTime(expires, data.SupportExpiresAt)
	}

	session := &model.Session{
		ID: security.Token(), UserID: u.ID, TokenHash: security.Digest(security.Token()), CSRF: security.Token(), Audience: "device",
		Proof: source.Proof, AuthTime: source.AuthTime, ExpiresAt: expires, SupportStamp: data.SupportStamp, IP: ip,
		UserAgent: ua,
	}

	if len(session.UserAgent) > 512 {
		session.UserAgent = strings.ToValidUTF8(session.UserAgent[:512], "")
	}

	if _, e = tx.Insert(session); e != nil {
		return nil, e
	}

	// 将设备会话 ID 写进令牌数据，再登记该应用的依赖方会话
	data.SessionID = session.ID
	data.AbsoluteExpiry = expires
	data.AccessTokenSeconds = client.AccessTokenSeconds

	if e = bindRPSession(ctx, database.TransactionOf(tx), data); e != nil {
		return nil, e
	}

	return session, nil
}

// issueDeviceTokens 存储访问凭证和可选的刷新凭证，并生成 ID 令牌
func issueDeviceTokens(
	ctx context.Context, tx *xorm.Session, data *TokenData, u *model.User, client *model.Client,
	d *deviceAuthorisation, session *model.Session, now time.Time,
) (map[string]any, error) {
	id := security.Token()
	access, e := op.CreateBearerToken(id, u.UID, Provider.Crypto())
	if e != nil {
		return nil, e
	}
	encoded, e := json.Marshal(data)
	if e != nil {
		return nil, e
	}
	accessExpiry := now.Add(time.Duration(client.AccessTokenSeconds) * time.Second)
	if !data.SupportExpiresAt.IsZero() {
		accessExpiry = minTime(accessExpiry, data.SupportExpiresAt)
	}

	transaction := database.TransactionOf(tx)
	if e = repository.InsertAccessToken(ctx, transaction, issuedToken(data, id, encoded, accessExpiry)); e != nil {
		return nil, e
	}
	response := map[string]any{
		"access_token": access, "token_type": "Bearer", "expires_in": int(accessExpiry.Sub(now).Seconds()),
		"scope": strings.Join(d.Scopes, " "),
	}

	// 仅发放由授权同意涵盖的可选凭据
	if slices.Contains(d.Scopes, "offline_access") {
		refresh := security.Token()

		record := issuedToken(data, security.Digest(refresh), encoded, session.ExpiresAt)
		if e = repository.InsertRefreshToken(ctx, transaction, record); e != nil {
			return nil, e
		}
		response["refresh_token"] = refresh
	}

	if slices.Contains(d.Scopes, "openid") {
		response["id_token"], e = op.CreateIDToken(
			context.WithValue(ctx, deviceUserSnapshotKey{}, u), config.Get().URLs.API, data,
			supportIDTokenLifetime((&Client{Model: *client}).IDTokenLifetime(), data.SupportExpiresAt),
			access, "", S, &Client{Model: *client},
		)
		if e != nil {
			return nil, e
		}
	}
	return response, nil
}
