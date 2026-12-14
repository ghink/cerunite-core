package oidc

import (
	"context"
	"database/sql"
	"errors"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"

	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

// validSubject 验证令牌的主体和应用状态
func (s *Storage) validSubject(ctx context.Context, sub, clientID string) error {
	u, e := repository.ByUID(ctx, sub)
	if errors.Is(e, apperrors.ErrRecordNotFound) {
		return protocol.ErrInvalidGrant()
	}
	if e != nil {
		return e
	}
	if u == nil || u.Disabled {
		return protocol.ErrInvalidGrant()
	}
	_, e = s.GetClientByClientID(ctx, clientID)
	return e
}

// usedRefreshGrant 标识已使用的家族，但不授予生成令牌的权限
type usedRefreshGrant struct{ TokenData }

// TokenRequestByRefreshToken 读取原始的授权信息或其相关的家族信息，且不对其进行任何修改
func (s *Storage) TokenRequestByRefreshToken(ctx context.Context, token string) (op.RefreshTokenRequest, error) {
	db := database.ForContext(ctx).DB().DB
	record, e := repository.ReadRefreshToken(ctx, db, security.Digest(token))
	if errors.Is(e, sql.ErrNoRows) {
		return nil, op.ErrInvalidRefreshToken
	}
	if e != nil {
		return nil, storageFailure(e, "oidc.refresh.lookup")
	}

	if record.Revoked {
		return nil, op.ErrInvalidRefreshToken
	}
	if record.Used {
		return &usedRefreshGrant{TokenData{ClientID: record.ClientID, Family: record.Family}}, nil
	}
	if record.Expired {
		return nil, op.ErrInvalidRefreshToken
	}

	// 在加载实时刷新记录后重新验证授权权限
	if e = checkFamily(ctx, db, record.Family); e != nil {
		return nil, e
	}
	data := new(TokenData)
	if e = model.DecodeStoredJSON([]byte(record.Data), data); e != nil {
		return nil, e
	}
	if e = s.validSubject(ctx, data.Subject, data.ClientID); e != nil {
		return nil, e
	}
	if e = checkSupportAuthority(ctx, db, data); e != nil {
		return nil, e
	}

	if e = checkMetadataToken(ctx, data); e != nil {
		return nil, e
	}
	if data.DeviceAuthorisationID != "" {
		if e = checkDeviceAccess(ctx, data); e != nil {
			return nil, e
		}
	}
	return data, nil
}

// validateRefreshGrant 在处理重放或选择作用域之前，先绑定已认证的客户端
func (s *Storage) validateRefreshGrant(ctx context.Context, grant op.RefreshTokenRequest, clientID string, scopes []string) error {
	if clientID == "" || grant.GetClientID() != clientID {
		return protocol.ErrInvalidGrant()
	}
	if used, ok := grant.(*usedRefreshGrant); ok {
		return s.revokeReplayedFamily(ctx, used.Family)
	}
	return op.ValidateRefreshTokenScopes(scopes, grant)
}

// revokeFamily 撤销刷新家族中的所有令牌
func (s *Storage) revokeFamily(ctx context.Context, family string) error {
	return database.TransactSQL(ctx, database.ForContext(ctx).DB().DB, nil, func(tx database.Transaction) error {
		return repository.RevokeTokenFamily(ctx, tx, family)
	})
}

// GetRefreshTokenInfo 返回有效的刷新令牌的主题和值
func (s *Storage) GetRefreshTokenInfo(ctx context.Context, clientID, token string) (string, string, error) {
	subject, e := repository.ReadLiveRefreshSubject(ctx, database.ForContext(ctx).DB().DB, security.Digest(token), clientID)
	if errors.Is(e, sql.ErrNoRows) {
		return "", "", op.ErrInvalidRefreshToken
	}
	if e != nil {
		return "", "", e
	}
	return subject, token, nil
}

// RevokeToken 撤销所提供的应用访问权限或刷新令牌
func (s *Storage) RevokeToken(ctx context.Context, token, subject, clientID string) *protocol.Error {
	family, e := repository.FindTokenFamily(ctx, database.ForContext(ctx).DB().DB, token, security.Digest(token), subject, clientID)
	if errors.Is(e, sql.ErrNoRows) {
		return nil
	}
	if e != nil {
		return protocolFailure(e, "oidc.revocation.lookup").(*protocol.Error)
	}
	if e = s.revokeFamily(ctx, family); e != nil {
		return protocolFailure(e, "oidc.revocation.persist").(*protocol.Error)
	}
	return nil
}
