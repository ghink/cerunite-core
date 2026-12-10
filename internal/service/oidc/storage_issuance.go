package oidc

import (
	"context"
	"slices"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"

	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"go.gh.ink/json"
)

// tokenData 从支持的请求类型中读取令牌元数据
func tokenData(req op.TokenRequest) (*TokenData, error) {
	// 按授权来源取得令牌数据，区分首次签发和沿用已有授权的轮换
	switch r := req.(type) {
	case *Request:
		if r == nil || !r.Proof.Valid() || !r.matchesSubject(r.Subject) {
			return nil, protocol.ErrInvalidGrant()
		}
		family := r.codeFamily
		if family == "" {
			family = security.Token()
		}
		return &TokenData{
			SupportAuthority: r.SupportAuthority, MetadataVersion: r.MetadataVersion, MetadataPolicyVersion: r.MetadataPolicyVersion,
			NativeConnectionID: r.NativeConnectionID, NativeEpoch: r.NativeEpoch, NativeIdentityID: r.NativeIdentityID,
			Subject: r.Subject, ClientID: r.Auth.ClientID, RedirectURI: r.Auth.RedirectURI, Scopes: slices.Clone(r.Auth.Scopes),
			Proof: r.Proof, AMR: r.Proof.AMR(), AuthTime: r.AuthTime, Family: family, SessionID: r.SessionID,
			codeExchange: r.codeFamily != "",
		}, nil

	case *TokenData:
		if r == nil || !r.Proof.Valid() || r.ImpersonationID != "" || r.ActorUID != "" {
			return nil, protocol.ErrInvalidGrant()
		}
		copy := *r
		copy.AMR = copy.Proof.AMR()
		copy.Scopes = slices.Clone(r.Scopes)
		copy.currentScopes = slices.Clone(r.currentScopes)
		return &copy, nil
	default:
		return nil, protocol.ErrUnsupportedGrantType()
	}
}

// permitsRedirect 验证回调与已锁定的应用注册是否匹配
func (client *grantClient) permitsRedirect(uri string) bool {
	var redirects []string
	if err := json.Unmarshal([]byte(client.redirects), &redirects); err != nil {
		return false
	}
	application := model.Client{Redirects: redirects, ApplicationType: client.applicationType, Dynamic: client.dynamic}
	return registeredRedirect(&Client{Model: application}, uri)
}

// lockInitialGrant 验证回调、实时源会话以及记录的授权同意，以便进行初始发布
func lockInitialGrant(ctx context.Context, tx database.Transaction, data *TokenData, userID string, client *grantClient) error {
	if !client.permitsRedirect(data.RedirectURI) {
		return protocol.ErrInvalidGrant()
	}

	// 现有的已批准代码在后续的浏览器重新认证后仍保持其凭证有效性
	if data.NativeConnectionID == "" {
		var rawProof string
		const query = "SELECT authentication::text FROM sessions WHERE id=$1 AND user_id=$2 AND audience='account' AND expires_at>clock_timestamp() FOR SHARE"

		if err := tx.QueryRowContext(ctx, query, data.SessionID, userID).Scan(&rawProof); err != nil {
			return grantReadFailure(err, protocol.ErrInvalidGrant(), "oidc.grant.session")
		}

		var proof model.AuthenticationProof

		if json.Unmarshal([]byte(rawProof), &proof) != nil || !proof.Valid() {
			return protocol.ErrInvalidGrant()
		}
	}

	covered, err := repository.ConsentCovers(ctx, tx, userID, data.ClientID, data.Scopes)
	if err != nil {
		return grantReadFailure(err, protocol.ErrInvalidGrant(), "oidc.grant.consent")
	}
	if !covered {
		return protocol.ErrInvalidGrant()
	}
	return nil
}

// CreateAccessToken 颁发并持续一个与源会话绑定的访问令牌
func (s *Storage) CreateAccessToken(ctx context.Context, req op.TokenRequest) (string, time.Time, error) {
	if err := s.rejectCodeReplay(ctx, req); err != nil {
		return "", time.Time{}, err
	}
	data, e := tokenData(req)
	if e != nil {
		return "", time.Time{}, e
	}
	var id string
	var expiry time.Time
	e = s.transactGrant(ctx, req, data, true, func(tx database.Transaction, client *grantClient) error {
		// 在插入访问令牌前绑定会话并确定有效期，两步使用同一事务
		if err := prepareTokenIssuance(ctx, tx, data, client, true); err != nil {
			return err
		}

		id, expiry, e = insertAccessToken(ctx, tx, data)
		if e != nil {
			return e
		}
		return checkClientSecretDeadline(ctx, tx)
	})
	if e != nil {
		return "", time.Time{}, e
	}
	setLogoutSID(req, data)
	return id, expiry, nil
}

// CreateAccessAndRefreshTokens 发放或轮换与会话绑定的访问令牌和刷新令牌
func (s *Storage) CreateAccessAndRefreshTokens(ctx context.Context, req op.TokenRequest, current string) (string, string, time.Time, error) {
	if err := s.rejectCodeReplay(ctx, req); err != nil {
		return "", "", time.Time{}, err
	}
	data, e := tokenData(req)
	if e != nil {
		return "", "", time.Time{}, e
	}

	var id, refresh string
	var expiry time.Time
	replayed := false
	e = s.transactGrant(ctx, req, data, current == "", func(tx database.Transaction, client *grantClient) error {
		// 在发出新的凭据之前，先使用之前的刷新凭据
		if current != "" {
			claim, err := repository.ClaimRefreshToken(ctx, tx, security.Digest(current), data.Subject, data.ClientID, data.Family)
			if err != nil {
				return storageFailure(err, "oidc.refresh.claim")
			}
			if claim != repository.RefreshClaimed {
				replayed = claim == repository.RefreshReplayed
				return op.ErrInvalidRefreshToken
			}
		}

		if err := prepareTokenIssuance(ctx, tx, data, client, current == ""); err != nil {
			return err
		}
		if !data.AbsoluteExpiry.After(data.IssuedAt) {
			return op.ErrInvalidRefreshToken
		}

		id, refresh, expiry, e = insertTokenPair(ctx, tx, data)
		if e != nil {
			return e
		}
		return checkClientSecretDeadline(ctx, tx)
	})

	// 只有在发行事务释放了锁之后，才进行完整的重放撤销操作
	if replayed {
		if issuance := currentTokenIssuance(ctx); issuance != nil {
			issuance.replayedFamily = data.Family
			return "", "", time.Time{}, op.ErrInvalidRefreshToken
		}
		return "", "", time.Time{}, s.revokeReplayedFamily(ctx, data.Family)
	}
	if e != nil {
		return "", "", time.Time{}, e
	}

	setLogoutSID(req, data)
	return id, refresh, expiry, nil
}
