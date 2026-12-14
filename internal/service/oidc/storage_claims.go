package oidc

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"slices"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/protocol/redirect"
	"git.ghink.net/ghink/cerunite-core/internal/repository"

	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"go.gh.ink/json"
)

// loadAccess 根据原始授权加载并重新验证访问令牌
func (s *Storage) loadAccess(ctx context.Context, id, subject string) (*TokenData, time.Time, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(id)
	if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != id || !security.ValidUID(subject) {
		return nil, time.Time{}, protocol.ErrAccessDenied()
	}

	db := database.ForContext(ctx).DB().DB
	raw, expires, e := repository.ReadLiveAccessToken(ctx, db, id, subject)
	if e != nil {
		return nil, expires, e
	}
	t := new(TokenData)
	if e = model.DecodeStoredJSON([]byte(raw), t); e != nil {
		return nil, expires, e
	}

	// 重新验证授权家族和当前账号权限
	if e = checkFamily(ctx, db, t.Family); e != nil {
		return nil, expires, e
	}
	e = s.validSubject(ctx, t.Subject, t.ClientID)
	if e == nil {
		e = checkSupportAuthority(ctx, db, t)
	}
	if e == nil {
		e = checkMetadataToken(ctx, t)
	}

	if e == nil && t.NativeConnectionID != "" {
		e = checkNativeAccess(ctx, t)
	}
	if e == nil && (t.ImpersonationID != "" || t.ActorUID != "") {
		e = checkImpersonationAccess(ctx, t)
	}
	if e == nil && t.DeviceAuthorisationID != "" {
		e = checkDeviceAccess(ctx, t)
	}
	return t, expires, e
}

// claims 从允许的作用域和当前配置中填充用户信息
func (s *Storage) claims(ctx context.Context, info *protocol.UserInfo, subject string, scopes []string) error {
	// 阅读拥有该账号的事务记录
	u, _ := ctx.Value(deviceUserSnapshotKey{}).(*model.User)
	var e error
	if u == nil || u.UID != subject {
		if issuance := currentTokenIssuance(ctx); issuance != nil {
			u, e = repository.NewUserRepository(issuance.session).ByUID(subject)
		} else {
			u, e = repository.ByUID(ctx, subject)
		}
	}
	if e != nil {
		return grantReadFailure(e, protocol.ErrAccessDenied(), "oidc.claims.account")
	}
	if u == nil || u.Disabled {
		return protocol.ErrAccessDenied()
	}

	info.Subject = u.UID
	if slices.Contains(scopes, "profile") {
		raw, _ := json.Marshal(u.Profile)
		if err := json.Unmarshal(raw, &info.UserInfoProfile); err != nil {
			return err
		}
		info.Name = u.DisplayName
		info.Picture = u.AvatarURL
		info.PreferredUsername = u.UID
		if u.Username != nil {
			info.PreferredUsername = *u.Username
		}
		info.UpdatedAt = protocol.FromTime(u.UpdatedAt)
	}

	if slices.Contains(scopes, "address") {
		if address, ok := u.Profile["address"]; ok {
			raw, _ := json.Marshal(address)
			info.Address = new(protocol.UserInfoAddress)
			if err := json.Unmarshal(raw, info.Address); err != nil {
				return err
			}
		}
	}
	if slices.Contains(scopes, "email") && u.Email != nil {
		info.Email = *u.Email
		info.EmailVerified = true
	}
	if slices.Contains(scopes, "phone") && u.Phone != nil {
		info.PhoneNumber = *u.Phone
		info.PhoneNumberVerified = true
	}
	return nil
}

// SetUserinfoFromScopes 让仅作用域的用户信息保持不变
func (s *Storage) SetUserinfoFromScopes(context.Context, *protocol.UserInfo, string, string, []string) error {
	return nil
}

// SetUserinfoFromRequest 填充请求相关的用户信息和依赖方会话声明
func (s *Storage) SetUserinfoFromRequest(ctx context.Context, info *protocol.UserInfo, r op.IDTokenRequest, scopes []string) error {
	if err := checkIDSupportAuthority(ctx, r); err != nil {
		return err
	}
	if sid := logoutSID(r); sid != "" {
		info.AppendClaims("sid", sid)
	}
	if err := s.claims(ctx, info, r.GetSubject(), scopes); err != nil {
		return err
	}
	return nil
}

// SetUserinfoFromToken 在验证令牌和请求来源后填充用户信息
func (s *Storage) SetUserinfoFromToken(ctx context.Context, info *protocol.UserInfo, id, subject, origin string) error {
	t, _, e := s.loadAccess(ctx, id, subject)
	if e != nil {
		return accessTokenFailure(e)
	}

	if origin != "" {
		c, e := s.GetClientByClientID(ctx, t.ClientID)
		if e != nil {
			return accessTokenFailure(e)
		}
		if !c.(*Client).allowsUserinfoOrigin(origin, t.RedirectURI) {
			return protocol.ErrAccessDenied()
		}
	}

	if e = s.claims(ctx, info, subject, t.Scopes); e != nil {
		return accessTokenFailure(e)
	}
	if t.ImpersonationID != "" {
		info.AppendClaims("act", map[string]string{"sub": t.ActorUID})
	}
	return nil
}

// allowsUserinfoOrigin 匹配已注册的浏览器来源和当前原生回调的确切来源
func (c *Client) allowsUserinfoOrigin(origin, grantedRedirect string) bool {
	for _, raw := range c.RedirectURIs() {
		if registered, err := redirect.Origin(raw); err == nil && registered == origin {
			return true
		}
	}

	// 原生应用还可使用本次授权回调的来源，前提是这个回调仍与登记规则匹配
	if c.Model.Dynamic || c.Model.ApplicationType != "native" || !registeredRedirect(c, grantedRedirect) {
		return false
	}
	granted, err := redirect.Origin(grantedRedirect)
	return err == nil && granted == origin
}

// SetIntrospectionFromToken 为实时应用令牌填充内省信息
func (s *Storage) SetIntrospectionFromToken(ctx context.Context, info *protocol.IntrospectionResponse, id, subject, clientID string) error {
	t, expires, e := s.loadAccess(ctx, id, subject)
	if e != nil {
		if errors.Is(e, sql.ErrNoRows) || errors.Is(e, op.ErrInvalidRefreshToken) {
			return protocol.ErrAccessDenied()
		}
		return e
	}
	if t.ClientID != clientID {
		return protocol.ErrAccessDenied()
	}

	ui := new(protocol.UserInfo)
	if e = s.claims(ctx, ui, subject, t.Scopes); e != nil {
		return e
	}
	info.SetUserInfo(ui)

	// 模拟访问令牌的主体是目标账号，内省结果另用 act 标识实际操作者
	if t.ImpersonationID != "" {
		info.Actor = &protocol.ActorClaims{Subject: t.ActorUID}
	}

	info.Active = true
	info.ClientID = t.ClientID
	info.Scope = t.Scopes
	info.Audience = t.GetAudience()
	info.Expiration = protocol.FromTime(expires)
	info.IssuedAt = protocol.FromTime(t.IssuedAt)
	info.TokenType = "Bearer"
	info.Issuer = config.Get().URLs.API
	return nil
}
