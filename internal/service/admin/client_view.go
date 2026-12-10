package admin

import (
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n/content"
)

// ApplicationView 包含已注册应用的公共管理员配置
type ApplicationView struct {
	// Revision 用于条件更新的保存的应用程序配置
	Revision int64 `json:"revision"`
	// Messaging 存储应用投递路由和翻译后的模板覆盖内容
	Messaging model.ApplicationMessaging `json:"messaging"`
	// ApplicationType 选择应用平台和交互模型
	ApplicationType string `json:"application_type"`
	// NameI18n 将语言标签映射到翻译后的应用名称
	NameI18n content.Text `json:"name_i18n"`
	// DescriptionI18n 将语言标签映射到翻译后的应用描述
	DescriptionI18n content.Text `json:"description_i18n"`
	// Description 包含默认应用描述
	Description string `json:"description"`
	// Branding 存储应用外观和策略链接
	Branding model.ApplicationBranding `json:"branding"`
	// Dynamic 记录应用程序是否使用了发现的元数据
	Dynamic bool `json:"dynamic"`
	// AllowDeviceAuthorisation 允许该应用对设备进行授权
	AllowDeviceAuthorisation bool `json:"allow_device_authorization"`
	// AllowImpersonation 允许该应用获得支持访问权限
	AllowImpersonation bool `json:"allow_impersonation"`
	// FrontchannelLogoutURI 定位应用浏览器注销通知端点
	FrontchannelLogoutURI string `json:"frontchannel_logout_uri"`
	// FrontchannelLogoutSessionRequired 控制浏览器注销通知是否包含会话标识符
	FrontchannelLogoutSessionRequired bool `json:"frontchannel_logout_session_required"`
	// BackchannelLogoutURI 定位应用服务器注销通知端点
	BackchannelLogoutURI string `json:"backchannel_logout_uri"`
	// BackchannelLogoutSessionRequired 控制服务器注销通知是否包含会话标识符
	BackchannelLogoutSessionRequired bool `json:"backchannel_logout_session_required"`
	// AccessTokenSeconds 指定访问令牌的有效期，单位为秒
	AccessTokenSeconds int `json:"access_token_seconds"`
	// IDTokenSeconds 指定身份令牌的有效期，单位为秒
	IDTokenSeconds int `json:"id_token_seconds"`
	// RefreshTokenDays 指定刷新令牌的有效期（以天为单位）
	RefreshTokenDays int `json:"refresh_token_days"`
	// MaxSessionAgeSeconds 限制接受的认证证据的年龄
	MaxSessionAgeSeconds int `json:"max_session_age_seconds"`
	// AllowWithoutPKCE 允许应用例外情况不适用 PKCE 要求
	AllowWithoutPKCE bool `json:"allow_without_pkce"`
	// RequireMFA 该应用需要另一个验证因素才能进行认证
	RequireMFA bool `json:"require_mfa"`
	// AllowedScopes 列出应用可以请求的作用域
	AllowedScopes []string `json:"allowed_scopes"`
	// ID 标识已注册的 Cerunite 应用
	ID string `json:"client_id"`
	// Name 包含资源显示标签
	Name string `json:"name"`
	// Kind 选择应用身份验证类别
	Kind string `json:"kind"`
	// Redirects 列出已注册的授权回调地址
	Redirects []string `json:"redirect_uris"`
	// LogoutRedirects 在注销后列出已注册的回邮地址
	LogoutRedirects []string `json:"post_logout_redirect_uris"`
	// Disabled 记录访问是否被禁用
	Disabled bool `json:"disabled"`
	// CreatedAt 记录资源创建的时间
	CreatedAt time.Time `json:"created_at"`
}

// applicationView 复制公共注册字段以用于管理响应
func applicationView(client model.Client) ApplicationView {
	return ApplicationView{
		Revision:  client.Revision,
		Messaging: client.Messaging, ApplicationType: client.ApplicationType,
		NameI18n: client.NameI18n, DescriptionI18n: client.DescriptionI18n,
		Description: client.Description, Branding: client.Branding,
		Dynamic: client.Dynamic, AllowDeviceAuthorisation: client.AllowDeviceAuthorisation,
		AllowImpersonation: client.AllowImpersonation, FrontchannelLogoutURI: client.FrontchannelLogoutURI,
		FrontchannelLogoutSessionRequired: client.FrontchannelLogoutSessionRequired, BackchannelLogoutURI: client.BackchannelLogoutURI,
		BackchannelLogoutSessionRequired: client.BackchannelLogoutSessionRequired, AccessTokenSeconds: client.AccessTokenSeconds,
		IDTokenSeconds: client.IDTokenSeconds, RefreshTokenDays: client.RefreshTokenDays,
		MaxSessionAgeSeconds: client.MaxSessionAgeSeconds, AllowWithoutPKCE: client.AllowWithoutPKCE,
		RequireMFA: client.RequireMFA, AllowedScopes: client.AllowedScopes,
		ID: client.ID, Name: client.Name,
		Kind: client.Kind, Redirects: client.Redirects,
		LogoutRedirects: client.LogoutRedirects, Disabled: client.Disabled,
		CreatedAt: client.CreatedAt,
	}
}
