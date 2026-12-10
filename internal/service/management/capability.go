package management

// WriteCapability 标识可供管理凭据使用的变更
type WriteCapability uint8

const (
	// CreateUser 允许创建普通账号
	CreateUser WriteCapability = iota + 1
	// UpdateUser 允许更新普通账号
	UpdateUser
	// DeleteUser 允许删除普通账号
	DeleteUser
	// ResetUserPassword 允许设置普通账号的密码
	ResetUserPassword
	// SendUserPasswordLink 允许向普通账号发送密码链接
	SendUserPasswordLink
	// EndUserSessions 允许终止普通账号的会话
	EndUserSessions
	// EndUserSession 允许结束一个普通账号会话
	EndUserSession
	// RevokeUserConsent 允许撤销普通账号的申请授权
	RevokeUserConsent
	// RemoveUserFactor 允许从普通账号中移除支持的验证因素
	RemoveUserFactor
	// UnlinkUserIdentity 允许解除普通账号的平台身份关联
	UnlinkUserIdentity
	// CreateInvitation 允许发出账号邀请
	CreateInvitation
	// RevokeInvitation 允许撤销账号邀请
	RevokeInvitation
	// UpdateDynamicClient 允许更改动态应用程序的启用状态
	UpdateDynamicClient
	// DeleteDynamicClient 允许删除动态应用
	DeleteDynamicClient
	// CreateClient 允许创建已注册的应用
	CreateClient
	// UpdateClient 允许更新已注册的应用
	UpdateClient
	// RotateClientSecret 允许轮换已注册应用的密钥
	RotateClientSecret
	// DeleteClient 允许删除已注册的应用
	DeleteClient
	// CreatePlatformConnection 允许注册小程序连接
	CreatePlatformConnection
	// StartPlatformAuthorisation 允许打开委托授权意图
	StartPlatformAuthorisation
	// ActivatePlatformConnection 允许激活小程序连接
	ActivatePlatformConnection
	// DisconnectPlatformConnection 允许断开小程序连接
	DisconnectPlatformConnection
	// DeletePlatformConnection 允许移除待处理的小程序连接
	DeletePlatformConnection
	writeCapabilityLimit
)

// valid 报告路由是否声明了支持的管理操作
func (capability WriteCapability) valid() bool {
	return capability >= CreateUser && capability < writeCapabilityLimit
}

// writeGrant 在凭证被重新检查之前，携带经过验证的写操作能力
type writeGrant struct {
	capability WriteCapability
	locked     bool
}

// writeGrantKey 确认授予此请求的能力
type writeGrantKey struct{}
