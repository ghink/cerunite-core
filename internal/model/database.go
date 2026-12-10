// Package model 定义账号、应用和协议记录以及用于列出它们的分页类型
package model

import (
	"time"
	_ "time/tzdata"

	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n/content"
	"git.ghink.net/ghink/cerunite-core/internal/protocol/oidcscope"
)

// ReportingZone 指定账号注册统计和管理报表使用的自然日时区
var ReportingZone = reportingZone()

// reportingZone 加载上海历年的时区规则，供注册和报表按同一日界线换算
func reportingZone() *time.Location {
	zone, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		return time.FixedZone("Asia/Shanghai", 8*60*60)
	}
	return zone
}

// User 在 HTTP 响应之外存储账号凭据、个人资料数据和安全版本信息
type User struct {
	// TemporaryPasswordHash 存储临时支持密码哈希值
	TemporaryPasswordHash string `xorm:"text 'temporary_password_hash'" json:"-"`
	// TemporaryPasswordExpiresAt 限制临时密码权限
	TemporaryPasswordExpiresAt *time.Time `xorm:"timestampz 'temporary_password_expires_at'" json:"-"`
	// TOTPPausedUntil 限制临时的二次因素暂停
	TOTPPausedUntil *time.Time `xorm:"timestampz 'totp_paused_until'" json:"-"`
	// Username 包含可选的账号登录名称
	Username *string `xorm:"varchar(128) unique 'username'" json:"-"`
	// Profile 包含公共自定义个人资料字段
	Profile map[string]any `xorm:"jsonb 'profile'" json:"-"`
	// PasswordChangedAt 记录永久密码的修订时间
	PasswordChangedAt time.Time `xorm:"timestampz 'password_changed_at'" json:"-"`
	// MustChangePassword 在普通账号访问之前需要更改密码
	MustChangePassword bool `xorm:"notnull default false 'must_change_password'" json:"-"`
	// RegistrationClientID 通过注册该账号的应用程序来识别该应用程序
	RegistrationClientID string `xorm:"text 'registration_client_id'" json:"-"`
	// ID 通过其私有数据库密钥来识别账号
	ID string `xorm:"pk uuid 'id'" json:"-"`
	// UID 使用其公共标识符来识别账号
	UID string `xorm:"varchar(12) notnull unique 'uid'" json:"-"`
	// Email 包含账号电子邮件地址
	Email *string `xorm:"varchar(254) unique 'email'" json:"-"`
	// Phone 包含账号电话号码
	Phone *string `xorm:"varchar(32) unique 'phone'" json:"-"`
	// PasswordHash 存储永久密码哈希值
	PasswordHash string `xorm:"text 'password_hash'" json:"-"`
	// DisplayName 包含界面中显示的名称
	DisplayName string `xorm:"varchar(80) 'display_name'" json:"-"`
	// AvatarURL 定位账号头像图片
	AvatarURL string `xorm:"text 'avatar_url'" json:"-"`
	// CustomData 包含管理员管理的私人账号数据
	CustomData map[string]any `xorm:"jsonb 'custom_data'" json:"-"`
	// LastSignInAt 记录最新的成功登录信息
	LastSignInAt *time.Time `xorm:"timestampz 'last_sign_in_at'" json:"-"`
	// Disabled 记录访问是否被禁用
	Disabled bool `xorm:"notnull default false 'disabled'" json:"-"`
	// Admin 记录账号是否拥有管理员权限
	Admin bool `xorm:"notnull default false 'admin'" json:"-"`
	// TOTPSecret 存储加密后的基于时间的第二因素密钥
	TOTPSecret string `xorm:"text 'totp_secret'" json:"-"`
	// TOTPLastStep 记录用于重放预防的最新接受的二次验证步骤
	TOTPLastStep int64 `xorm:"bigint notnull default 0 'totp_last_step'" json:"-"`
	// CreatedAt 记录资源创建的时间
	CreatedAt time.Time `xorm:"created timestampz 'created_at'" json:"-"`
	// UpdatedAt 记录资源上次更改的时间
	UpdatedAt time.Time `xorm:"timestampz 'updated_at'" json:"-"`
}

// TableName 返回数据库表名
func (User) TableName() string { return "users" }

// BeforeInsert 在插入之前初始化所需的记录值
func (u *User) BeforeInsert() {
	if u.Profile == nil {
		u.Profile = map[string]any{}
	}

	if u.PasswordChangedAt.IsZero() {
		u.PasswordChangedAt = time.Now().UTC()
	}

	if u.CustomData == nil {
		u.CustomData = map[string]any{}
	}

	if u.UpdatedAt.IsZero() {
		u.UpdatedAt = time.Now().UTC()
	}
}

// PublicUser 包含浏览器响应中允许显示的账号信息
type PublicUser struct {
	// Username 包含可选的账号登录名称
	Username *string `json:"username"`
	// Profile 包含公共自定义个人资料字段
	Profile map[string]any `json:"profile"`
	// UID 使用其公共标识符来识别账号
	UID string `json:"uid"`
	// Email 包含账号电子邮件地址
	Email *string `json:"email"`
	// Phone 包含账号电话号码
	Phone *string `json:"phone"`
	// DisplayName 包含界面中显示的名称
	DisplayName string `json:"display_name"`
	// AvatarURL 定位账号头像图片
	AvatarURL string `json:"avatar_url"`
	// Disabled 记录访问是否被禁用
	Disabled bool `json:"disabled"`
	// Admin 记录账号是否拥有管理员权限
	Admin bool `json:"admin"`
	// TOTPEnabled 报告是否注册了基于时间的第二因素
	TOTPEnabled bool `json:"totp_enabled"`
	// HasPassword 该账号是否有永久密码
	HasPassword bool `json:"has_password"`
	// CreatedAt 记录资源创建的时间
	CreatedAt time.Time `json:"created_at"`
	// UpdatedAt 标识个人资料的最新版本
	UpdatedAt time.Time `json:"updated_at"`
}

// Public 返回账号资料，不包括私有身份验证字段
func (u User) Public() PublicUser {
	return PublicUser{
		Username:    u.Username,
		Profile:     u.Profile,
		UID:         u.UID,
		Email:       u.Email,
		Phone:       u.Phone,
		DisplayName: u.DisplayName,
		AvatarURL:   u.AvatarURL,
		Disabled:    u.Disabled,
		Admin:       u.Admin,
		TOTPEnabled: u.TOTPSecret != "",
		HasPassword: u.PasswordHash != "",
		CreatedAt:   u.CreatedAt,
		UpdatedAt:   u.UpdatedAt,
	}
}

// Session 存储经过认证的会话及其来源权限
type Session struct {
	// Proof 存储权威的版本化验证因素
	Proof AuthenticationProof `xorm:"jsonb notnull 'authentication'" json:"-"`
	// SupportStamp 将权限绑定到捕获的临时支持版本
	SupportStamp string `xorm:"text notnull default '' 'support_stamp'" json:"-"`
	// ID 标识存储的记录
	ID string `xorm:"pk text 'id'" json:"id"`
	// UserID 通过其私有数据库密钥来识别拥有该账号
	UserID string `xorm:"uuid notnull index 'user_id'" json:"-"`
	// TokenHash 存储用于解析不透明会话凭据的摘要
	TokenHash string `xorm:"text notnull unique 'token_hash'" json:"-"`
	// CSRF 存储用于受保护操作的浏览器令牌
	CSRF string `xorm:"text notnull 'csrf'" json:"-"`
	// Audience 标识由会话授予的浏览器权限
	Audience string `xorm:"varchar(16) notnull 'audience'" json:"audience"`
	// Method 显示从验证的凭证中得出的标签
	Method string `xorm:"text notnull 'method'" json:"method"`
	// MFA 展示从验证过的凭证中得出的保证
	MFA bool `xorm:"notnull default false 'mfa'" json:"mfa"`
	// AuthTime 记录身份验证凭证建立的时间
	AuthTime time.Time `xorm:"timestampz notnull 'auth_time'" json:"auth_time"`
	// ExpiresAt 限制存储的会话生命周期
	ExpiresAt time.Time `xorm:"timestampz notnull index 'expires_at'" json:"expires_at"`
	// CreatedAt 记录资源创建的时间
	CreatedAt time.Time `xorm:"created timestampz 'created_at'" json:"created_at"`
	// IP 记录可信客户端网络地址
	IP string `xorm:"text 'ip'" json:"ip"`
	// UserAgent 记录客户端软件标识
	UserAgent    string `xorm:"text 'user_agent'" json:"user_agent"`
	databaseTime time.Time
	observedTime time.Time
}

// TableName 返回数据库表名
func (Session) TableName() string { return "sessions" }

// BeforeInsert 从权威的会话凭证中获取展示字段
func (s *Session) BeforeInsert() {
	s.AuthTime = s.AuthTime.UTC().Truncate(time.Microsecond)
	s.Method, s.MFA = s.Proof.Method(), s.Proof.HasMFA()
}

// Credential 存储已注册的通行密钥凭据
type Credential struct {
	// ID 标识存储的记录
	ID string `xorm:"pk text 'id'" json:"id"`
	// UserID 通过其私有数据库密钥来识别拥有该账号
	UserID string `xorm:"uuid notnull index 'user_id'" json:"-"`
	// Name 包含资源显示标签
	Name string `xorm:"varchar(80) notnull 'name'" json:"name"`
	// Data 存储已序列化的通行密钥凭据和计数器
	Data string `xorm:"text notnull 'data'" json:"-"`
	// CreatedAt 记录资源创建的时间
	CreatedAt time.Time `xorm:"created timestampz 'created_at'" json:"created_at"`
}

// TableName 返回数据库表名
func (Credential) TableName() string { return "credentials" }

// RecoveryCode 存储一个哈希后的单次使用账号恢复代码
type RecoveryCode struct {
	// UserID 通过其私有数据库密钥来识别拥有该账号
	UserID string `xorm:"uuid notnull index 'user_id'" json:"-"`
	// Hash 存储一次性恢复代码的摘要
	Hash string `xorm:"pk text 'hash'" json:"-"`
	// CreatedAt 记录资源创建的时间
	CreatedAt time.Time `xorm:"created timestampz 'created_at'" json:"-"`
}

// TableName 返回数据库表名
func (RecoveryCode) TableName() string { return "recovery_codes" }

// ApplicationBranding 包含特定应用的登录标识和法律链接
type ApplicationBranding struct {
	// DisplayNameI18n 将语言标签映射到翻译后的品牌名称
	DisplayNameI18n content.Text `json:"display_name_i18n"`
	// DisplayName 包含界面中显示的名称
	DisplayName string `json:"display_name"`
	// LogoURL 定位应用标志
	LogoURL string `json:"logo_url"`
	// DarkLogoURL 定位深色背景下的徽标变体
	DarkLogoURL string `json:"dark_logo_url"`
	// TermsURL 定位服务条款
	TermsURL string `json:"terms_url"`
	// PrivacyURL 定位隐私政策
	PrivacyURL string `json:"privacy_url"`
}

// Client 存储已注册的应用及其身份验证策略
type Client struct {
	// Messaging 存储应用投递路由和翻译后的模板覆盖内容
	Messaging ApplicationMessaging `xorm:"jsonb 'messaging'" json:"messaging"`
	// ApplicationType 选择应用平台和交互模型
	ApplicationType string `json:"application_type"`
	// NameI18n 将语言标签映射到翻译后的应用名称
	NameI18n content.Text `xorm:"jsonb 'name_i18n'" json:"name_i18n"`
	// DescriptionI18n 将语言标签映射到翻译后的应用描述
	DescriptionI18n content.Text `xorm:"jsonb 'description_i18n'" json:"description_i18n"`
	// Description 包含默认应用描述
	Description string `xorm:"text 'description'" json:"description"`
	// Branding 存储应用外观和策略链接
	Branding ApplicationBranding `xorm:"jsonb 'branding'" json:"branding"`

	// Dynamic 记录应用程序是否使用了发现的元数据
	Dynamic bool `xorm:"'dynamic'" json:"dynamic"`
	// AllowDeviceAuthorisation 允许该应用对设备进行授权
	AllowDeviceAuthorisation bool `xorm:"'allow_device_authorisation'" json:"allow_device_authorization"`
	// Revision 标识保存的应用配置
	Revision int64 `xorm:"'revision'" json:"-"`
	// DeviceVersion 当应用设备策略发生变化时，会撤销设备权限
	DeviceVersion int64 `xorm:"'device_version'" json:"-"`
	// AllowImpersonation 允许该应用获得支持访问权限
	AllowImpersonation bool `xorm:"'allow_impersonation'" json:"allow_impersonation"`
	// FrontchannelLogoutVersion 标识当前浏览器的注销通知配置
	FrontchannelLogoutVersion int64 `xorm:"'frontchannel_logout_version'" json:"-"`
	// FrontchannelLogoutURI 定位应用浏览器注销通知端点
	FrontchannelLogoutURI string `xorm:"'frontchannel_logout_uri'" json:"frontchannel_logout_uri"`
	// FrontchannelLogoutSessionRequired 控制浏览器注销通知是否包含会话标识符
	FrontchannelLogoutSessionRequired bool `xorm:"'frontchannel_logout_session_required'" json:"frontchannel_logout_session_required"`
	// BackchannelLogoutURI 定位应用服务器注销通知端点
	BackchannelLogoutURI string `xorm:"'backchannel_logout_uri'" json:"backchannel_logout_uri"`
	// BackchannelLogoutSessionRequired 控制服务器注销通知是否包含会话标识符
	BackchannelLogoutSessionRequired bool `xorm:"'backchannel_logout_session_required'" json:"backchannel_logout_session_required"`
	// LogoutVersion 将依赖方会话绑定到当前的注销配置
	LogoutVersion int64 `xorm:"'logout_version'" json:"-"`
	// AccessTokenSeconds 指定访问令牌的有效期，单位为秒
	AccessTokenSeconds int `xorm:"'access_token_seconds'" json:"access_token_seconds"`
	// IDTokenSeconds 指定身份令牌的有效期，单位为秒
	IDTokenSeconds int `xorm:"'id_token_seconds'" json:"id_token_seconds"`
	// RefreshTokenDays 指定刷新令牌的有效期（以天为单位）
	RefreshTokenDays int `xorm:"'refresh_token_days'" json:"refresh_token_days"`
	// MaxSessionAgeSeconds 限制接受的认证证据的年龄
	MaxSessionAgeSeconds int `xorm:"'max_session_age_seconds'" json:"max_session_age_seconds"`
	// AllowWithoutPKCE 允许应用例外情况不适用 PKCE 要求
	AllowWithoutPKCE bool `xorm:"'allow_without_pkce'" json:"allow_without_pkce"`
	// RequireMFA 该应用需要另一个验证因素才能进行认证
	RequireMFA bool `xorm:"'require_mfa'" json:"require_mfa"`
	// AllowedScopes 列出应用可以请求的作用域
	AllowedScopes []string `xorm:"jsonb 'allowed_scopes'" json:"allowed_scopes"`
	// ID 标识已注册的 Cerunite 应用
	ID string `xorm:"pk text 'id'" json:"client_id"`
	// Name 包含资源显示标签
	Name string `xorm:"varchar(120) notnull 'name'" json:"name"`
	// Kind 选择应用身份验证类别
	Kind string `xorm:"varchar(16) notnull 'kind'" json:"kind"`
	// SecretHash 存储客户端身份验证的哈希值
	SecretHash string `xorm:"text 'secret_hash'" json:"-"`
	// PreviousSecretHash 存储由最新轮换替换的凭据
	PreviousSecretHash string `xorm:"text 'previous_secret_hash'" json:"-"`
	// PreviousSecretExpiresAt 终止之前凭据的部署重叠
	PreviousSecretExpiresAt *time.Time `xorm:"timestampz 'previous_secret_expires_at'" json:"-"`
	// Redirects 列出已注册的授权回调地址
	Redirects []string `xorm:"jsonb notnull 'redirects'" json:"redirect_uris"`
	// LogoutRedirects 在注销后列出已注册的回邮地址
	LogoutRedirects []string `xorm:"jsonb notnull 'logout_redirects'" json:"post_logout_redirect_uris"`
	// Disabled 记录访问是否被禁用
	Disabled bool `xorm:"notnull default false 'disabled'" json:"disabled"`
	// CreatedAt 记录资源创建的时间
	CreatedAt time.Time `xorm:"created timestampz 'created_at'" json:"created_at"`
}

// TableName 返回数据库表名
func (Client) TableName() string { return "oidc_clients" }

// BeforeInsert 在插入之前初始化所需的记录值
func (c *Client) BeforeInsert() {
	if c.ApplicationType == "" {
		c.ApplicationType = "spa"

		if c.Kind == "confidential" {
			c.ApplicationType = "traditional_web"
		}
	}

	if c.DeviceVersion == 0 {
		c.DeviceVersion = 1
	}

	if c.FrontchannelLogoutVersion == 0 {
		c.FrontchannelLogoutVersion = 1
	}

	if c.LogoutVersion == 0 {
		c.LogoutVersion = 1
	}
	// 应用现有的令牌生命周期和默认应用作用域
	if c.AccessTokenSeconds == 0 {
		c.AccessTokenSeconds = 600
	}

	if c.IDTokenSeconds == 0 {
		c.IDTokenSeconds = 600
	}

	if c.RefreshTokenDays == 0 {
		c.RefreshTokenDays = 30
	}

	if c.AllowedScopes == nil {
		c.AllowedScopes = oidcscope.Supported(true)
	}
}

// Audit 存储一个经过清理的身份验证操作审计记录
type Audit struct {
	// Details 包含安全的结构化审计上下文
	Details map[string]any `xorm:"jsonb 'details'" json:"details"`
	// Outcome 记录被审计操作是否成功
	Outcome string `xorm:"text 'outcome'" json:"outcome"`
	// ClientID 标识 Cerunite 应用
	ClientID string `xorm:"text 'client_id'" json:"client_id"`
	// RequestID 标识相关的请求或交互
	RequestID string `xorm:"text 'request_id'" json:"request_id"`
	// UserAgent 记录客户端软件标识
	UserAgent string `xorm:"text 'user_agent'" json:"user_agent"`
	// ID 标识存储的记录
	ID int64 `xorm:"pk autoincr 'id'" json:"id"`
	// Actor 标识执行该操作的用户或服务
	Actor string `xorm:"text 'actor'" json:"actor"`
	// Target 标识受审计操作影响的资源
	Target string `xorm:"text 'target'" json:"target"`
	// Event 标识被审计的操作
	Event string `xorm:"text notnull 'event'" json:"event"`
	// IP 记录可信客户端网络地址
	IP string `xorm:"text 'ip'" json:"ip"`
	// CreatedAt 记录资源创建的时间
	CreatedAt time.Time `xorm:"created timestampz 'created_at'" json:"created_at"`
}

// TableName 返回数据库表名
func (Audit) TableName() string { return "audits" }

// BeforeInsert 在插入之前初始化所需的记录值
func (a *Audit) BeforeInsert() {
	if a.Details == nil {
		a.Details = map[string]any{}
	}

	if a.Outcome == "" {
		a.Outcome = "success"
	}
}
