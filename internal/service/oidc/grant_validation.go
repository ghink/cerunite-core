package oidc

import (
	"context"
	"errors"
	"slices"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/dynamic"

	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"go.gh.ink/json"
)

// grantClient 包含用于令牌发布的应用策略
type grantClient struct {
	kind               string
	applicationType    string
	secretHash         string
	previousSecretHash string
	previousSecretEnd  *time.Time
	redirects          string
	allowedScopes      string
	accessTokenSeconds int
	refreshDays        int
	maxSessionAge      int
	requireMFA         bool
	dynamic            bool
}

// lockGrant 锁定并验证账号、应用和来源授权以生成令牌
func lockGrant(ctx context.Context, tx database.Transaction, data *TokenData, initial bool) (*grantClient, error) {
	if !data.Proof.Valid() {
		return nil, protocol.ErrInvalidGrant()
	}

	var userID string
	var disabled bool

	if err := tx.QueryRowContext(ctx, "SELECT id,disabled FROM users WHERE uid=$1 FOR SHARE", data.Subject).Scan(&userID, &disabled); err != nil {
		return nil, grantReadFailure(err, protocol.ErrInvalidGrant(), "oidc.grant.user")
	}

	if disabled {
		return nil, protocol.ErrInvalidGrant()
	}

	// 重新验证应用策略以及授权的确切来源
	client, err := lockGrantClient(ctx, tx, data.ClientID)

	if err != nil {
		return nil, err
	}

	if !initial || data.codeExchange {
		if err := lockFamily(ctx, tx, data.Family); err != nil {
			return nil, err
		}

		if err := checkFamily(ctx, tx, data.Family); err != nil {
			if data.codeExchange && errors.Is(err, op.ErrInvalidRefreshToken) {
				return nil, protocol.ErrInvalidGrant()
			}
			return nil, err
		}
	}

	if err := validateGrantClient(ctx, tx, data, client, initial); err != nil {
		return nil, err
	}

	if err := lockGrantSource(ctx, tx, data, client, userID, initial); err != nil {
		return nil, err
	}

	if err := checkSupportAuthority(ctx, tx, data); err != nil {
		return nil, err
	}
	return client, bindLockedClientSecret(ctx, tx, client, data.ClientID)
}

// lockGrantClient 加载并锁定当前应用令牌策略
func lockGrantClient(ctx context.Context, tx database.Transaction, id string) (*grantClient, error) {
	var client grantClient
	var disabled bool
	const query = `SELECT disabled,kind,secret_hash,previous_secret_hash,previous_secret_expires_at,redirects::text,
		access_token_seconds,refresh_token_days,max_session_age_seconds,require_mfa,allowed_scopes::text,dynamic,
		application_type
		FROM oidc_clients WHERE id=$1 FOR SHARE`
	err := tx.QueryRowContext(ctx, query, id).Scan(
		&disabled, &client.kind, &client.secretHash, &client.previousSecretHash, &client.previousSecretEnd, &client.redirects,
		&client.accessTokenSeconds, &client.refreshDays, &client.maxSessionAge, &client.requireMFA, &client.allowedScopes, &client.dynamic, &client.applicationType)
	if err != nil {
		return nil, grantReadFailure(err, protocol.ErrInvalidClient(), "oidc.grant.client")
	}
	if disabled {
		return nil, protocol.ErrInvalidClient()
	}
	return &client, nil
}

// validateGrantClient 应用已锁定的应用元数据、会话和凭据策略
func validateGrantClient(ctx context.Context, tx database.Transaction, data *TokenData, client *grantClient, initial bool) error {
	if client.dynamic {
		if err := dynamic.ValidateSQL(ctx, tx, data.ClientID, data.MetadataVersion, data.MetadataPolicyVersion, !initial); err != nil {
			return metadataGrantFailure(err, protocol.ErrInvalidGrant(), "oidc.grant.metadata")
		}
	} else if data.MetadataVersion != 0 || data.MetadataPolicyVersion != 0 {
		return protocol.ErrInvalidGrant()
	}

	if client.requireMFA && !data.Proof.HasMFA() {
		return protocol.ErrLoginRequired()
	}
	// 设备审批已经记录了年龄决策；其实时权限通过 lockGrantSource 进行验证
	if data.DeviceAuthorisationID == "" && client.maxSessionAge > 0 {
		now, err := database.TransactionWallClock(ctx, tx)
		if err != nil {
			return apperrors.WithContext(err, "oidc.grant.clock")
		}
		if now.Sub(data.AuthTime) > time.Duration(client.maxSessionAge)*time.Second {
			return protocol.ErrLoginRequired()
		}
	}

	var allowed []string

	if json.Unmarshal([]byte(client.allowedScopes), &allowed) != nil {
		return protocol.ErrInvalidScope()
	}

	return validateGrantedScopes(allowed, data.Scopes)
}

// validateGrantedScopes 验证当前应用策略中请求的权限范围是否合法
func validateGrantedScopes(allowed, requested []string) error {
	for _, scope := range requested {
		if !slices.Contains(allowed, scope) {
			return protocol.ErrInvalidScope()
		}
	}

	return nil
}

// bindLockedClientSecret 重新验证所提供的凭据与锁定应用的匹配情况
func bindLockedClientSecret(ctx context.Context, tx database.Transaction, client *grantClient, id string) error {
	if client.kind != "confidential" {
		return nil
	}
	snapshot := protocolState(ctx).client
	if snapshot == nil || snapshot.ID != id {
		return protocol.ErrInvalidClient()
	}

	var now time.Time

	// 轮换期间同时检查上一版密钥的有效期，匹配旧密钥时保留它的截止时间
	if client.previousSecretEnd != nil {
		var err error
		now, err = database.TransactionWallClock(ctx, tx)
		if err != nil {
			return apperrors.WithContext(err, "oidc.grant.client_clock")
		}
	}

	expires, matches := model.MatchClientSecret(client.secretHash, client.previousSecretHash, snapshot.Hash, client.previousSecretEnd, now)
	if !matches {
		return protocol.ErrInvalidClient()
	}
	snapshot.expires = expires
	return nil
}

// checkClientSecretDeadline 在授权过程中拒绝已过期的先前凭据
func checkClientSecretDeadline(ctx context.Context, tx database.Transaction) error {
	snapshot := protocolState(ctx).client
	if snapshot == nil || snapshot.expires.IsZero() {
		return nil
	}
	now, err := database.TransactionWallClock(ctx, tx)
	if err != nil {
		return apperrors.WithContext(err, "oidc.grant.client_deadline")
	}
	if !snapshot.expires.After(now) {
		return protocol.ErrInvalidClient()
	}
	return nil
}

// lockGrantSource 验证设备、原生和初始浏览器授权权限
func lockGrantSource(ctx context.Context, tx database.Transaction, data *TokenData, client *grantClient, userID string, initial bool) error {
	if data.DeviceAuthorisationID != "" {
		if initial {
			return protocol.ErrInvalidGrant()
		}
		if err := lockDeviceGrant(ctx, tx, data, userID); err != nil {
			return err
		}
	}
	if data.NativeConnectionID != "" {
		if err := lockNativeGrant(ctx, tx, data, userID); err != nil {
			return err
		}
	}
	if initial {
		return lockInitialGrant(ctx, tx, data, userID, client)
	}
	return nil
}
