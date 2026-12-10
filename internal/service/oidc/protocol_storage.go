package oidc

import (
	"context"
	"errors"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	jose "github.com/go-jose/go-jose/v4"
	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

// protocolStorage 在 OIDC 提供方边界处映射存储失败
type protocolStorage struct{ storage *Storage }

var _ op.Storage = (*protocolStorage)(nil)
var _ op.CanSetUserinfoFromRequest = (*protocolStorage)(nil)
var _ op.CanTerminateSessionFromRequest = (*protocolStorage)(nil)

// Health 检查协议存储的可用性
func (s *protocolStorage) Health(ctx context.Context) error {
	return contextualProtocolFailure(ctx, s.storage.Health(ctx), "oidc.Health")
}

// CreateAuthRequest 验证并存储授权请求
func (s *protocolStorage) CreateAuthRequest(ctx context.Context, request *protocol.AuthRequest, subject string) (op.AuthRequest, error) {
	value1, err := s.storage.CreateAuthRequest(ctx, request, subject)
	return value1, contextualProtocolFailure(ctx, err, "oidc.CreateAuthRequest")
}

// AuthRequestByID 加载授权请求
func (s *protocolStorage) AuthRequestByID(ctx context.Context, id string) (op.AuthRequest, error) {
	value1, err := s.storage.AuthRequestByID(ctx, id)
	return value1, contextualProtocolFailure(ctx, err, "oidc.AuthRequestByID")
}

// AuthRequestByCode 加载一次性授权码
func (s *protocolStorage) AuthRequestByCode(ctx context.Context, code string) (op.AuthRequest, error) {
	value1, err := s.storage.AuthRequestByCode(ctx, code)
	return value1, contextualProtocolFailure(ctx, err, "oidc.AuthRequestByCode")
}

// SaveAuthCode 存储一次性授权码
func (s *protocolStorage) SaveAuthCode(ctx context.Context, id, code string) error {
	return contextualProtocolFailure(ctx, s.storage.SaveAuthCode(ctx, id, code), "oidc.SaveAuthCode")
}

// DeleteAuthRequest 删除已完成的授权请求
func (s *protocolStorage) DeleteAuthRequest(ctx context.Context, id string) error {
	return contextualProtocolFailure(ctx, s.storage.DeleteAuthRequest(ctx, id), "oidc.DeleteAuthRequest")
}

// CreateAccessToken 生成访问令牌
func (s *protocolStorage) CreateAccessToken(ctx context.Context, request op.TokenRequest) (string, time.Time, error) {
	value1, value2, err := s.storage.CreateAccessToken(ctx, request)
	return value1, value2, contextualProtocolFailure(ctx, err, "oidc.CreateAccessToken")
}

// CreateAccessAndRefreshTokens 发放或轮换访问令牌和刷新令牌对
func (s *protocolStorage) CreateAccessAndRefreshTokens(ctx context.Context, request op.TokenRequest, current string) (string, string, time.Time, error) {
	value1, value2, value3, err := s.storage.CreateAccessAndRefreshTokens(ctx, request, current)
	return value1, value2, value3, contextualProtocolFailure(ctx, err, "oidc.CreateAccessAndRefreshTokens")
}

// TokenRequestByRefreshToken 加载刷新令牌的授权信息
func (s *protocolStorage) TokenRequestByRefreshToken(ctx context.Context, token string) (op.RefreshTokenRequest, error) {
	value1, err := s.storage.TokenRequestByRefreshToken(ctx, token)
	if errors.Is(err, apperrors.ErrServiceUnavailable) || errors.Is(err, apperrors.ErrOIDCFamilyRevocationUnavailable) {
		err = apperrors.WithContext(apperrors.WithCause(apperrors.ErrOAuthServiceUnavailable, err), "oidc.TokenRequestByRefreshToken")
		if state := protocolState(ctx).failure; state != nil {
			state.failure = err
		}
		return nil, err
	}
	return value1, contextualProtocolFailure(ctx, err, "oidc.TokenRequestByRefreshToken")
}

// TerminateSession 结束选定的浏览器会话
func (s *protocolStorage) TerminateSession(ctx context.Context, subject, clientID string) error {
	return contextualProtocolFailure(ctx, s.storage.TerminateSession(ctx, subject, clientID), "oidc.TerminateSession")
}

// TerminateSessionFromRequest 终止由结束会话请求选定的会话
func (s *protocolStorage) TerminateSessionFromRequest(ctx context.Context, request *op.EndSessionRequest) (string, error) {
	value1, err := s.storage.TerminateSessionFromRequest(ctx, request)
	return value1, contextualProtocolFailure(ctx, err, "oidc.TerminateSessionFromRequest")
}

// GetRefreshTokenInfo 加载刷新令牌的所有者
func (s *protocolStorage) GetRefreshTokenInfo(ctx context.Context, clientID, token string) (string, string, error) {
	value1, value2, err := s.storage.GetRefreshTokenInfo(ctx, clientID, token)
	return value1, value2, contextualProtocolFailure(ctx, err, "oidc.GetRefreshTokenInfo")
}

// SigningKey 返回当前的令牌签名密钥
func (s *protocolStorage) SigningKey(ctx context.Context) (op.SigningKey, error) {
	value1, err := s.storage.SigningKey(ctx)
	return value1, contextualProtocolFailure(ctx, err, "oidc.SigningKey")
}

// SignatureAlgorithms 返回支持的签名算法
func (s *protocolStorage) SignatureAlgorithms(ctx context.Context) ([]jose.SignatureAlgorithm, error) {
	value1, err := s.storage.SignatureAlgorithms(ctx)
	return value1, contextualProtocolFailure(ctx, err, "oidc.SignatureAlgorithms")
}

// KeySet 返回公共验证密钥
func (s *protocolStorage) KeySet(ctx context.Context) ([]op.Key, error) {
	value1, err := s.storage.KeySet(ctx)
	return value1, contextualProtocolFailure(ctx, err, "oidc.KeySet")
}

// GetClientByClientID 加载一个活动的协议客户端
func (s *protocolStorage) GetClientByClientID(ctx context.Context, clientID string) (op.Client, error) {
	value1, err := s.storage.GetClientByClientID(ctx, clientID)
	return value1, contextualProtocolFailure(ctx, err, "oidc.GetClientByClientID")
}

// AuthorizeClientIDSecret 验证一个保密的客户端凭据
func (s *protocolStorage) AuthorizeClientIDSecret(ctx context.Context, clientID, secret string) error {
	return contextualProtocolFailure(ctx, s.storage.AuthorizeClientIDSecret(ctx, clientID, secret), "oidc.AuthorizeClientIDSecret")
}

// SetUserinfoFromScopes 仅应用作用域内的用户信息
func (s *protocolStorage) SetUserinfoFromScopes(ctx context.Context, info *protocol.UserInfo, subject, clientID string, scopes []string) error {
	return contextualProtocolFailure(ctx, s.storage.SetUserinfoFromScopes(ctx, info, subject, clientID, scopes), "oidc.SetUserinfoFromScopes")
}

// SetUserinfoFromRequest 应用与请求相关的用户信息
func (s *protocolStorage) SetUserinfoFromRequest(ctx context.Context, info *protocol.UserInfo, request op.IDTokenRequest, scopes []string) error {
	return contextualProtocolFailure(ctx, s.storage.SetUserinfoFromRequest(ctx, info, request, scopes), "oidc.SetUserinfoFromRequest")
}

// SetUserinfoFromToken 使用经过验证的令牌中的用户信息
func (s *protocolStorage) SetUserinfoFromToken(ctx context.Context, info *protocol.UserInfo, id, subject, origin string) error {
	return contextualProtocolFailure(ctx, s.storage.SetUserinfoFromToken(ctx, info, id, subject, origin), "oidc.SetUserinfoFromToken")
}

// SetIntrospectionFromToken 应用经过验证的令牌中的内省信息
func (s *protocolStorage) SetIntrospectionFromToken(ctx context.Context, info *protocol.IntrospectionResponse, id, subject, clientID string) error {
	return contextualProtocolFailure(ctx, s.storage.SetIntrospectionFromToken(ctx, info, id, subject, clientID), "oidc.SetIntrospectionFromToken")
}

// GetPrivateClaimsFromScopes 返回额外的私有声明
func (s *protocolStorage) GetPrivateClaimsFromScopes(ctx context.Context, subject, clientID string, scopes []string) (map[string]any, error) {
	value1, err := s.storage.GetPrivateClaimsFromScopes(ctx, subject, clientID, scopes)
	return value1, contextualProtocolFailure(ctx, err, "oidc.GetPrivateClaimsFromScopes")
}

// GetKeyByIDAndClientID 加载客户端断言密钥
func (s *protocolStorage) GetKeyByIDAndClientID(ctx context.Context, keyID, clientID string) (*jose.JSONWebKey, error) {
	value1, err := s.storage.GetKeyByIDAndClientID(ctx, keyID, clientID)
	return value1, contextualProtocolFailure(ctx, err, "oidc.GetKeyByIDAndClientID")
}

// ValidateJWTProfileScopes 验证 JWT 承载者授权作用域
func (s *protocolStorage) ValidateJWTProfileScopes(ctx context.Context, subject string, scopes []string) ([]string, error) {
	value1, err := s.storage.ValidateJWTProfileScopes(ctx, subject, scopes)
	return value1, contextualProtocolFailure(ctx, err, "oidc.ValidateJWTProfileScopes")
}

// RevokeToken 撤销一个令牌并记录其协议失败
func (s *protocolStorage) RevokeToken(ctx context.Context, token, subject, clientID string) *protocol.Error {
	err := s.storage.RevokeToken(ctx, token, subject, clientID)
	if err == nil {
		return nil
	}
	return contextualProtocolFailure(ctx, err, "oidc.RevokeToken").(*protocol.Error)
}
