package model

import (
	"reflect"
	"slices"
)

// ClientAuthority 仅包含决定可授予权限的应用设置
// 设备授权版本和授权撤销共用此处的字段和集合比较规则
type ClientAuthority struct {
	// ID 将权限绑定到已注册的应用
	ID string `json:"id"`
	// Kind 选择客户端身份验证类别
	Kind string `json:"kind"`
	// ApplicationType 选择平台和交互模型
	ApplicationType string `json:"application_type"`
	// Dynamic 根据发现的元数据识别受管理的应用
	Dynamic bool `json:"dynamic"`
	// Disabled 记录该应用是否可以认证
	Disabled bool `json:"disabled"`
	// Redirects 包含规范的授权回调集
	Redirects []string `json:"redirects"`
	// LogoutRedirects 包含规范的注销返回集
	LogoutRedirects []string `json:"logout_redirects"`
	// AllowedScopes 包含规范的作用域集合
	AllowedScopes []string `json:"allowed_scopes"`
	// AccessTokenSeconds 限制访问凭据的生命周期
	AccessTokenSeconds int `json:"access_token_seconds"`
	// IDTokenSeconds 身份断言有效期
	IDTokenSeconds int `json:"id_token_seconds"`
	// RefreshTokenDays 限制刷新系列的生命周期
	RefreshTokenDays int `json:"refresh_token_days"`
	// MaxSessionAgeSeconds 限制可接受的认证年龄
	MaxSessionAgeSeconds int `json:"max_session_age_seconds"`
	// AllowWithoutPKCE 记录允许的凭证例外情况
	AllowWithoutPKCE bool `json:"allow_without_pkce"`
	// RequireMFA 记录所需的身份验证信息
	RequireMFA bool `json:"require_mfa"`
	// AllowDevice 允许该应用进行设备授权
	AllowDevice bool `json:"allow_device_authorization"`
	// AllowImpersonation 允许管理员将权限委托给应用
	AllowImpersonation bool `json:"allow_impersonation"`
	// FrontchannelURI 将浏览器注销投递功能绑定到其端点上
	FrontchannelURI string `json:"frontchannel_logout_uri"`
	// FrontchannelSessionRequired 控制浏览器注销会话声明
	FrontchannelSessionRequired bool `json:"frontchannel_logout_session_required"`
	// FrontchannelVersion 保留浏览器注销配置版本
	FrontchannelVersion int64 `json:"frontchannel_logout_version"`
	// BackchannelURI 将服务器注销功能与端点绑定
	BackchannelURI string `json:"backchannel_logout_uri"`
	// BackchannelSessionRequired 控制服务器注销会话声明
	BackchannelSessionRequired bool `json:"backchannel_logout_session_required"`
	// BackchannelVersion 保留服务器注销配置版本
	BackchannelVersion int64 `json:"logout_version"`
}

// GrantAuthority 提取不可变的授权策略，不包括展示、消息传递或生成的设备修订内容
func (c Client) GrantAuthority() ClientAuthority {
	return ClientAuthority{
		ID: c.ID, Kind: c.Kind, ApplicationType: c.ApplicationType, Dynamic: c.Dynamic,
		Disabled:  c.Disabled,
		Redirects: authoritySet(c.Redirects), LogoutRedirects: authoritySet(c.LogoutRedirects), AllowedScopes: authoritySet(c.AllowedScopes),
		AccessTokenSeconds: c.AccessTokenSeconds, IDTokenSeconds: c.IDTokenSeconds, RefreshTokenDays: c.RefreshTokenDays,
		MaxSessionAgeSeconds: c.MaxSessionAgeSeconds, AllowWithoutPKCE: c.AllowWithoutPKCE, RequireMFA: c.RequireMFA,
		AllowDevice: c.AllowDeviceAuthorisation, AllowImpersonation: c.AllowImpersonation,
		FrontchannelURI: c.FrontchannelLogoutURI, FrontchannelSessionRequired: c.FrontchannelLogoutSessionRequired,
		FrontchannelVersion: c.FrontchannelLogoutVersion, BackchannelURI: c.BackchannelLogoutURI,
		BackchannelSessionRequired: c.BackchannelLogoutSessionRequired, BackchannelVersion: c.LogoutVersion,
	}
}

// SameGrantAuthority 报告两个应用快照是否授权了相同的权限
func (c Client) SameGrantAuthority(other Client) bool {
	return reflect.DeepEqual(c.GrantAuthority(), other.GrantAuthority())
}

// authoritySet 返回一个独立的有序集合，同时不会改变存储的展示顺序
func authoritySet(values []string) []string {
	result := append([]string{}, values...)
	slices.Sort(result)
	return slices.Compact(result)
}
