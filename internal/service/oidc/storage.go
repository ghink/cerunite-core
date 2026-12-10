package oidc

import (
	"context"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	jose "github.com/go-jose/go-jose/v4"
	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

var _ op.Storage = (*Storage)(nil)
var _ op.CanSetUserinfoFromRequest = (*Storage)(nil)

// Health 验证提供方数据库和缓存的可用性
func (s *Storage) Health(ctx context.Context) error {
	engine := database.ForContext(ctx)
	if engine == nil {
		return apperrors.WithContext(apperrors.ErrDatabaseUnavailable, "oidc.health.database")
	}
	if err := engine.DB().DB.PingContext(ctx); err != nil {
		return apperrors.WithContext(err, "oidc.health.database")
	}
	client := cache.ForContext(ctx).Redis
	if client == nil {
		return apperrors.WithContext(apperrors.ErrCacheUnavailable, "oidc.health.cache")
	}
	return apperrors.WithContext(apperrors.WithCause(apperrors.ErrCacheUnavailable, client.Ping(ctx).Err()), "oidc.health.cache")
}

// GetPrivateClaimsFromScopes 不返回额外的私有声明范围
func (s *Storage) GetPrivateClaimsFromScopes(context.Context, string, string, []string) (map[string]any, error) {
	return nil, nil
}

// GetKeyByIDAndClientID 拒绝不支持的 JWT 客户端断言
func (s *Storage) GetKeyByIDAndClientID(context.Context, string, string) (*jose.JSONWebKey, error) {
	return nil, protocol.ErrUnsupportedGrantType()
}

// ValidateJWTProfileScopes 拒绝不受支持的 JWT 声明授权作用域
func (s *Storage) ValidateJWTProfileScopes(context.Context, string, []string) ([]string, error) {
	return nil, protocol.ErrUnsupportedGrantType()
}
