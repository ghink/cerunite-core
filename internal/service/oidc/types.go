package oidc

import (
	"net/url"
	"slices"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/service/dynamic"

	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"go.gh.ink/toolbox/data"
)

// Request 存储授权请求及其验证后的浏览器或原生权限
type Request struct {
	// Proof 保留此授权的权威验证因素
	Proof model.AuthenticationProof `json:"proof"`
	// 支持机构保留原始支持修订版本，并设定严格的截止日期
	SupportAuthority
	// MetadataVersion 将权限绑定到发现的应用元数据版本
	MetadataVersion int64 `json:"metadata_version"`
	// MetadataPolicyVersion 将权限绑定到发现的应用策略修订版本
	MetadataPolicyVersion int64 `json:"metadata_policy_version"`
	// LogoutSessionID 标识关联的依赖方注销会话
	LogoutSessionID string `json:"logout_session_id"`
	// NativeConnectionID 标识源原生平台连接
	NativeConnectionID string `json:"native_connection_id"`
	// NativeEpoch 将本地权限绑定到捕获的连接版本
	NativeEpoch int64 `json:"native_epoch"`
	// NativeIdentityID 标识链接的平台身份
	NativeIdentityID string `json:"native_identity_id"`
	// RequireMFA 该应用需要另一个验证因素才能进行认证
	RequireMFA bool `json:"require_mfa"`
	// MaxSessionAgeSeconds 限制接受的认证证据的年龄
	MaxSessionAgeSeconds int `json:"max_session_age_seconds"`
	// ID 标识存储的记录
	ID string `json:"id"`
	// Auth 存储经过验证的协议授权请求
	Auth protocol.AuthRequest `json:"auth"`
	// ExpectedSubject 记录由验证后的身份令牌提示所需的账号信息
	ExpectedSubject string `json:"expected_subject"`
	// Subject 通过其公共标识符识别已认证的账号
	Subject string `json:"subject"`
	// AuthTime 记录身份验证凭证建立的时间
	AuthTime time.Time `json:"auth_time"`
	// AMR 列出已建立的认证方法
	AMR []string `json:"amr"`
	// Complete 记录授权交互是否完成
	Complete bool `json:"complete"`
	// Denied 记录浏览器是否拒绝了授权
	Denied bool `json:"denied"`
	// Binding 将请求绑定到其浏览器交互凭证
	Binding string `json:"binding"`
	// CreatedAt 记录资源创建的时间
	CreatedAt time.Time `json:"created_at"`
	// SessionID 标识源已认证的会话
	SessionID  string `json:"session_id"`
	codeHash   string
	codeFamily string
	codeReplay bool
	revision   int64
}

// GetID 返回请求或应用程序标识符
func (r *Request) GetID() string { return r.ID }

// GetACR 返回身份验证保证类
func (r *Request) GetACR() string {
	if r.Proof.HasMFA() {
		return "urn:cerunite:acr:mfa"
	}

	return "urn:cerunite:acr:single_factor"
}

// GetAMR 返回请求所使用的身份验证方法
func (r *Request) GetAMR() []string { return r.Proof.AMR() }

// GetAudience 返回令牌的应用受众
func (r *Request) GetAudience() []string { return []string{r.Auth.ClientID} }

// GetAuthTime 返回账号身份验证时间
func (r *Request) GetAuthTime() time.Time { return r.AuthTime }

// GetClientID 返回应用标识符
func (r *Request) GetClientID() string { return r.Auth.ClientID }

// GetCodeChallenge 返回请求的 PKCE 质询和方法
func (r *Request) GetCodeChallenge() *protocol.CodeChallenge {
	if r.Auth.CodeChallenge == "" && r.Auth.CodeChallengeMethod == "" {
		return nil
	}

	return &protocol.CodeChallenge{Challenge: r.Auth.CodeChallenge, Method: r.Auth.CodeChallengeMethod}
}

// GetNonce 返回请求的 ID 令牌 nonce
func (r *Request) GetNonce() string { return r.Auth.Nonce }

// GetRedirectURI 返回已注册的授权回调地址
func (r *Request) GetRedirectURI() string { return r.Auth.RedirectURI }

// GetResponseType 返回所需的 OIDC 响应类型
func (r *Request) GetResponseType() protocol.ResponseType { return r.Auth.ResponseType }

// GetResponseMode 返回所需的 OIDC 响应模式
func (r *Request) GetResponseMode() protocol.ResponseMode { return r.Auth.ResponseMode }

// GetScopes 返回已授权的或请求的作用域
func (r *Request) GetScopes() []string { return r.Auth.Scopes }

// GetState 返回应用的授权状态
func (r *Request) GetState() string { return r.Auth.State }

// GetSubject 返回经过认证的账号标识符
func (r *Request) GetSubject() string { return r.Subject }

// Done 报告授权交互是否完成
func (r *Request) Done() bool { return r.Complete && r.matchesSubject(r.Subject) }

// TokenData 存储与已颁发的令牌绑定的源授权和身份验证凭证
type TokenData struct {
	// Proof 独立于协议显示引用，保留已验证的因素
	Proof model.AuthenticationProof `json:"proof"`
	// 支持机构保留原始支持修订版本，并设定严格的截止日期
	SupportAuthority
	// MetadataVersion 将权限绑定到发现的应用元数据版本
	MetadataVersion int64 `json:"metadata_version"`
	// MetadataPolicyVersion 将权限绑定到发现的应用策略修订版本
	MetadataPolicyVersion int64 `json:"metadata_policy_version"`
	// DeviceAuthorisationID 标识设备凭据来源的设备授权
	DeviceAuthorisationID string `json:"device_authorization_id"`
	// ImpersonationID 标识源支持访问票据
	ImpersonationID string `json:"impersonation_id"`
	// ActorUID 通过支持访问来识别管理员
	ActorUID string `json:"actor_uid"`
	// LogoutSessionID 标识关联的依赖方注销会话
	LogoutSessionID string `json:"logout_session_id"`
	// NativeConnectionID 标识源原生平台连接
	NativeConnectionID string `json:"native_connection_id"`
	// NativeEpoch 将本地权限绑定到捕获的连接版本
	NativeEpoch int64 `json:"native_epoch"`
	// NativeIdentityID 标识链接的平台身份
	NativeIdentityID string `json:"native_identity_id"`
	// AccessTokenSeconds 指定访问令牌的有效期，单位为秒
	AccessTokenSeconds int `json:"access_token_seconds"`
	// Subject 通过其公共标识符识别已认证的账号
	Subject string `json:"subject"`
	// ClientID 标识 Cerunite 应用
	ClientID string `json:"client_id"`
	// RedirectURI 存储与授权绑定的已注册回调
	RedirectURI string `json:"redirect_uri"`
	// Scopes 保留原始的刷新权限或已保存的访问令牌作用域
	Scopes []string `json:"scopes"`
	// AMR 列出已建立的认证方法
	AMR []string `json:"amr"`
	// AuthTime 记录身份验证凭证建立的时间
	AuthTime time.Time `json:"auth_time"`
	// IssuedAt 记录授权证据发放的时间
	IssuedAt time.Time `json:"issued_at"`
	// Family 标识用于轮换和重放撤销的刷新系列
	Family string `json:"family"`
	// SessionID 标识源已认证的会话
	SessionID string `json:"session_id"`
	// AbsoluteExpiry 独立于单个令牌的生命周期来授权
	AbsoluteExpiry time.Time `json:"absolute_expiry"`
	currentScopes  []string
	codeExchange   bool
}

// GetSubject 返回经过认证的账号标识符
func (t *TokenData) GetSubject() string { return t.Subject }

// GetAudience 返回令牌的应用受众
func (t *TokenData) GetAudience() []string { return []string{t.ClientID} }

// GetScopes 返回为此次发布选定的作用域的拥有副本
func (t *TokenData) GetScopes() []string {
	if t.currentScopes != nil {
		return slices.Clone(t.currentScopes)
	}
	return slices.Clone(t.Scopes)
}

// GetAMR 返回请求所使用的身份验证方法
func (t *TokenData) GetAMR() []string { return t.Proof.AMR() }

// GetAuthTime 返回账号身份验证时间
func (t *TokenData) GetAuthTime() time.Time { return t.AuthTime }

// GetClientID 返回应用标识符
func (t *TokenData) GetClientID() string { return t.ClientID }

// SetCurrentScopes 为当前令牌请求设置作用域
func (t *TokenData) SetCurrentScopes(scopes []string) {
	t.currentScopes = append([]string{}, scopes...)
}

// Client 使已注册的应用程序适应 OIDC 提供方协议
type Client struct {
	// Model 包含已注册的应用设置
	Model model.Client
	// Metadata 包含已验证的发现的应用程序快照
	Metadata *dynamic.Snapshot
	lifetime *grantLifetime
}

// GetID 返回请求或应用程序标识符
func (c *Client) GetID() string { return c.Model.ID }

// RedirectURIs 返回已注册的应用回调地址
func (c *Client) RedirectURIs() []string { return c.Model.Redirects }

// PostLogoutRedirectURIs 返回已注册的登出后回调地址
func (c *Client) PostLogoutRedirectURIs() []string { return c.Model.LogoutRedirects }

// ApplicationType 返回客户端个人资料的提供程序应用类型
func (c *Client) ApplicationType() op.ApplicationType {
	if c.Model.Dynamic || c.Model.ApplicationType == "native" {
		return op.ApplicationTypeNative
	}

	if c.Model.Kind == "public" {
		return op.ApplicationTypeUserAgent
	}

	return op.ApplicationTypeWeb
}

// AuthMethod 返回应用的令牌端点身份验证方法
func (c *Client) AuthMethod() protocol.AuthMethod {
	if c.Model.Kind == "public" {
		return protocol.AuthMethodNone
	}

	return protocol.AuthMethodBasic
}

// ResponseTypes 返回支持的授权码响应类型
func (c *Client) ResponseTypes() []protocol.ResponseType {
	return []protocol.ResponseType{protocol.ResponseTypeCode}
}

// GrantTypes 返回该应用可用的授权信息
func (c *Client) GrantTypes() []protocol.GrantType {
	if c.Model.Dynamic {
		grants := []protocol.GrantType{protocol.GrantTypeCode}

		if c.Metadata != nil && c.Metadata.Metadata.Refresh {
			grants = append(grants, protocol.GrantTypeRefreshToken)
		}

		return grants
	}

	// 静态客户端默认支持授权码和刷新令牌，另外两种授权按各自的开关启用
	grants := []protocol.GrantType{protocol.GrantTypeCode, protocol.GrantTypeRefreshToken}

	if c.Model.AllowImpersonation {
		grants = append(grants, protocol.GrantType(impersonationGrant))
	}

	if c.Model.AllowDeviceAuthorisation && c.Model.Kind == "public" {
		grants = append(grants, protocol.GrantType(deviceGrant))
	}

	return grants
}

// LoginURL 构建浏览器交互恢复地址
func (c *Client) LoginURL(id string) string {
	return data.StrConcat(config.Get().URLs.API, "/oidc/resume?request=", url.QueryEscape(id))
}

// AccessTokenType 返回不透明的持有者访问令牌类型
func (c *Client) AccessTokenType() op.AccessTokenType { return op.AccessTokenTypeBearer }

// IDTokenLifetime 返回应用的 ID 令牌生命周期
func (c *Client) IDTokenLifetime() time.Duration {
	lifetime := time.Duration(c.Model.IDTokenSeconds) * time.Second

	if lifetime == 0 {
		lifetime = 10 * time.Minute
	}

	if c.lifetime != nil {
		return supportIDTokenLifetime(lifetime, c.lifetime.deadline)
	}

	return lifetime
}

// DevMode 报告该应用是否允许本地开发传输
func (c *Client) DevMode() bool { return config.Get().Development && !c.Model.Dynamic }

// RestrictAdditionalIdTokenScopes 当刷新操作仅选择用户信息作用域时，包含会话声明
func (c *Client) RestrictAdditionalIdTokenScopes() func([]string) []string {
	return func(scopes []string) []string {
		if slices.Contains(scopes, protocol.ScopeOpenID) {
			return scopes
		}
		// 提供者在过滤掉用户信息的作用域后，会调用 ID 令牌声明钩子
		return append([]string{protocol.ScopeOpenID}, scopes...)
	}
}

// RestrictAdditionalAccessTokenScopes 返回额外的访问令牌作用域过滤器
func (c *Client) RestrictAdditionalAccessTokenScopes() func([]string) []string {
	return func(s []string) []string { return s }
}

// IsScopeAllowed 拒绝额外的由提供方定义的作用域
func (c *Client) IsScopeAllowed(string) bool { return false }

// IDTokenUserinfoClaimsAssertion 禁用额外的用户信息声明
func (c *Client) IDTokenUserinfoClaimsAssertion() bool { return false }

// ClockSkew 返回被接受的令牌时钟偏差
func (c *Client) ClockSkew() time.Duration { return 0 }

var _ op.AuthRequest = (*Request)(nil)
var _ op.RefreshTokenRequest = (*TokenData)(nil)
var _ op.Client = (*Client)(nil)
