package oidc

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
)

// prepareTokenIssuance 绑定依赖方会话并计算已锁定的授权的生命周期
func prepareTokenIssuance(ctx context.Context, tx database.Transaction, data *TokenData, client *grantClient, initial bool) error {
	// 把这次授权绑定到依赖方会话，使后续退出可以找到对应的应用会话
	if err := bindRPSession(ctx, tx, data); err != nil {
		return err
	}
	now, err := database.TransactionWallClock(ctx, tx)
	if err != nil {
		return storageFailure(err, "oidc.token.clock")
	}

	data.IssuedAt = now
	data.AccessTokenSeconds = client.accessTokenSeconds
	if initial {
		// 按客户端设置计算授权的绝对截止时间，后续轮换沿用这条边界
		data.AbsoluteExpiry = now.Add(time.Duration(client.refreshDays) * 24 * time.Hour)
	}
	if deadline := data.SupportExpiresAt; !deadline.IsZero() {
		if !deadline.After(now) {
			return protocol.ErrInvalidGrant()
		}
		data.AbsoluteExpiry = minTime(data.AbsoluteExpiry, deadline)
		if lifetime := protocolState(ctx).lifetime; lifetime != nil {
			lifetime.deadline = deadline
		}
	}
	return nil
}

// insertAccessToken 存储选定的访问作用域及其数据库时钟截止时间
func insertAccessToken(ctx context.Context, tx database.Transaction, data *TokenData) (string, time.Time, error) {
	raw, err := encodeAccessToken(data)
	if err != nil {
		return "", time.Time{}, err
	}
	id := security.Token()
	expiry := data.IssuedAt.Add(time.Duration(data.AccessTokenSeconds) * time.Second)
	if !data.SupportExpiresAt.IsZero() {
		expiry = minTime(expiry, data.SupportExpiresAt)
	}
	if err := repository.InsertAccessToken(ctx, tx, issuedToken(data, id, raw, expiry)); err != nil {
		return "", time.Time{}, err
	}
	if issuance := currentTokenIssuance(ctx); issuance != nil {
		issuance.accessLifetime = expiry.Sub(data.IssuedAt)
	}
	return id, expiry, nil
}

// insertTokenPair 在发行过程中存储访问和刷新凭据
func insertTokenPair(ctx context.Context, tx database.Transaction, data *TokenData) (string, string, time.Time, error) {
	id, expiry, err := insertAccessToken(ctx, tx, data)
	if err != nil {
		return "", "", time.Time{}, err
	}
	// 在访问作用域较窄时保留原有的刷新权限
	refreshRaw, err := encodeTokenData(data)
	if err != nil {
		return "", "", time.Time{}, err
	}
	refresh := security.Token()
	if err := repository.InsertRefreshToken(ctx, tx, issuedToken(data, security.Digest(refresh), refreshRaw, data.AbsoluteExpiry)); err != nil {
		return "", "", time.Time{}, err
	}
	return id, refresh, expiry, nil
}

// issuedToken 记录某个凭据的源会话和授权信息
func issuedToken(data *TokenData, key string, raw []byte, expiry time.Time) repository.IssuedToken {
	return repository.IssuedToken{
		Key: key, Subject: data.Subject, ClientID: data.ClientID, Family: data.Family,
		SessionID: data.SessionID, Data: raw, ExpiresAt: expiry,
	}
}
