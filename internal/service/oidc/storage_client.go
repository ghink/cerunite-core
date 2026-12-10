package oidc

import (
	"context"
	"slices"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/dynamic"

	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

// GetClientByClientID 加载已注册的应用或验证的动态客户端
func (s *Storage) GetClientByClientID(ctx context.Context, id string) (op.Client, error) {
	c := new(model.Client)
	ok, e := database.ForContext(ctx).Context(ctx).ID(id).Get(c)
	if e != nil {
		return nil, database.QueryFailure(e, "oidc.client.lookup")
	}
	if !ok || c.Disabled {
		return nil, protocol.ErrInvalidClient()
	}

	client := &Client{Model: *c}
	client.lifetime = protocolState(ctx).lifetime

	// 在动态令牌交换之前，需要预先准备的元数据快照
	if c.Dynamic {
		bound := metadataSnapshot(ctx)
		if protocolState(ctx).tokenEndpoint && bound == nil {
			cause := apperrors.WithContext(apperrors.ErrDynamicClientUnavailable, "oidc.token.metadata")
			return nil, protocol.ErrInvalidClient().WithParent(cause)
		}
		snapshot, err := dynamic.Current(ctx, id)
		if err != nil {
			return nil, metadataGrantFailure(err, protocol.ErrInvalidClient(), "oidc.client.metadata")
		}

		if bound != nil &&
			(bound.ClientID != id || bound.Version != snapshot.Version || bound.PolicyVersion != snapshot.PolicyVersion) {
			return nil, protocol.ErrInvalidClient()
		}
		if c.Name != snapshot.Metadata.Name || !slices.Equal(c.Redirects, snapshot.Metadata.Redirects) || !slices.Equal(c.AllowedScopes, snapshot.Metadata.Scopes) {
			return nil, protocol.ErrInvalidClient()
		}
		client.Metadata = snapshot
	}
	return client, nil
}

// AuthorizeClientIDSecret 验证应用程序的机密客户端密钥
func (s *Storage) AuthorizeClientIDSecret(ctx context.Context, id, secret string) error {
	client, e := s.GetClientByClientID(ctx, id)
	if e != nil {
		return e
	}

	c := client.(*Client)
	digest := security.Digest(secret)
	var now time.Time
	if c.Model.PreviousSecretExpiresAt != nil {
		now, e = database.WallClock(database.ForContext(ctx).Context(ctx))
		if e != nil {
			return apperrors.WithContext(e, "oidc.client.secret_clock")
		}
	}
	if _, matches := c.Model.MatchSecret(digest, now); !matches {
		return protocol.ErrInvalidClient()
	}

	// 在请求上下文里保留这次通过验证的密钥摘要，签发时可再次核对
	if snapshot := protocolState(ctx).client; snapshot != nil {
		snapshot.ID = id
		snapshot.Hash = digest
	}
	return nil
}
