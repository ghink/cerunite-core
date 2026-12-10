package admin

import (
	"net/url"
	"slices"
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/protocol/oidcscope"
	"git.ghink.net/ghink/cerunite-core/internal/service/logout"
)

// clientPolicy 应用并验证应用身份验证和令牌设置
func clientPolicy(req *ApplicationInput, c *model.Client, development bool) error {
	if err := clientProfile(req, c); err != nil {
		return err
	}

	if err := clientPresentation(req, c); err != nil {
		return err
	}

	if req.AllowDeviceAuthorisation != nil {
		c.AllowDeviceAuthorisation = *req.AllowDeviceAuthorisation
	}
	if c.AllowDeviceAuthorisation && c.Kind != "public" {
		return apperrors.WithField(apperrors.ErrFieldIncompatible, "allow_device_authorization")
	}
	if req.AllowImpersonation != nil {
		c.AllowImpersonation = *req.AllowImpersonation
	}
	if err := clientLogoutPolicy(req, c, development); err != nil {
		return err
	}
	return clientTokenPolicy(req, c)
}

// clientLogoutPolicy 应用并验证前端通道和后端通道的注销设置
func clientLogoutPolicy(req *ApplicationInput, c *model.Client, development bool) error {
	if req.FrontchannelLogoutURI != nil {
		c.FrontchannelLogoutURI = strings.TrimSpace(*req.FrontchannelLogoutURI)
	}
	if req.FrontchannelLogoutSessionRequired != nil {
		c.FrontchannelLogoutSessionRequired = *req.FrontchannelLogoutSessionRequired
	}

	// 在匹配来源之前，验证前端传输层和保留的协议参数
	if c.FrontchannelLogoutURI != "" {
		if err := validateClientURLs("frontchannel_logout_uri", []string{c.FrontchannelLogoutURI}, true, false, development); err != nil {
			return err
		}
		parsed, _ := url.Parse(c.FrontchannelLogoutURI)
		query, err := url.ParseQuery(parsed.RawQuery)
		if err != nil || query.Has("iss") || query.Has("sid") {
			return apperrors.WithField(apperrors.ErrFieldNotificationQuery, "frontchannel_logout_uri")
		}

		if !logout.ValidFrontURI(c.FrontchannelLogoutURI, c.Redirects) {
			return apperrors.WithField(apperrors.ErrFieldCallbackOrigin, "frontchannel_logout_uri")
		}
	}
	if c.FrontchannelLogoutSessionRequired && c.FrontchannelLogoutURI == "" {
		return apperrors.WithField(apperrors.ErrFieldNotificationRequired, "frontchannel_logout_session_required")
	}

	if req.BackchannelLogoutURI != nil {
		c.BackchannelLogoutURI = strings.TrimSpace(*req.BackchannelLogoutURI)
	}
	if req.BackchannelLogoutSessionRequired != nil {
		c.BackchannelLogoutSessionRequired = *req.BackchannelLogoutSessionRequired
	}
	if c.BackchannelLogoutURI != "" {
		if err := validateClientURLs("backchannel_logout_uri", []string{c.BackchannelLogoutURI}, true, false, development); err != nil {
			return err
		}
	}
	if c.BackchannelLogoutSessionRequired && c.BackchannelLogoutURI == "" {
		return apperrors.WithField(apperrors.ErrFieldNotificationRequired, "backchannel_logout_session_required")
	}

	return nil
}

// clientTokenPolicy 应用令牌生命周期、身份验证要求和允许的作用域
func clientTokenPolicy(req *ApplicationInput, c *model.Client) error {
	if req.AccessTokenSeconds != nil {
		c.AccessTokenSeconds = *req.AccessTokenSeconds
	}
	if req.IDTokenSeconds != nil {
		c.IDTokenSeconds = *req.IDTokenSeconds
	}
	if req.RefreshTokenDays != nil {
		c.RefreshTokenDays = *req.RefreshTokenDays
	}
	if req.MaxSessionAgeSeconds != nil {
		c.MaxSessionAgeSeconds = *req.MaxSessionAgeSeconds
	}

	if req.AllowWithoutPKCE != nil {
		c.AllowWithoutPKCE = *req.AllowWithoutPKCE
	}
	if c.AllowWithoutPKCE && (c.Kind != "confidential" || c.Dynamic) {
		return apperrors.WithField(apperrors.ErrFieldIncompatible, "allow_without_pkce")
	}
	if req.RequireMFA != nil {
		c.RequireMFA = *req.RequireMFA
	}
	if req.AllowedScopes != nil {
		c.AllowedScopes = req.AllowedScopes
	}

	// 仅应用请求提供的令牌策略字段，最后统一校验合并后的组合
	return validateClientTokens(c)
}

// validateClientTokens 标识每个生命周期和公共身份范围约束
func validateClientTokens(c *model.Client) error {
	for _, entry := range []struct {
		field                   string
		value, minimum, maximum int
	}{
		{"access_token_seconds", c.AccessTokenSeconds, 60, 3600}, {"id_token_seconds", c.IDTokenSeconds, 60, 3600},
		{"refresh_token_days", c.RefreshTokenDays, 1, 90}, {"max_session_age_seconds", c.MaxSessionAgeSeconds, 0, 7776000},
	} {
		if err := fieldNumber(entry.field, entry.value, entry.minimum, entry.maximum); err != nil {
			return err
		}
	}
	if len(c.AllowedScopes) > 6 {
		return apperrors.WithFieldRange(apperrors.ErrFieldCollectionSize, "allowed_scopes", 1, 6)
	}

	// 明确要求身份作用域，并逐项检查应用可以申请的其他权限
	if !slices.Contains(c.AllowedScopes, "openid") {
		return apperrors.WithField(apperrors.ErrFieldOpenIDRequired, "allowed_scopes")
	}

	for _, v := range c.AllowedScopes {
		if !oidcscope.Valid(v, true) {
			return apperrors.WithField(apperrors.ErrFieldChoice, "allowed_scopes")
		}
	}
	return nil
}
