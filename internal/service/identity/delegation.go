package identity

// DelegationSubject 在不暴露存储凭据的情况下，识别一个委托的授权
type DelegationSubject struct {
	// ConnectionID 标识委托的连接
	ConnectionID string
	// ClientID 标识关联的 Cerunite 应用
	ClientID string
	// Actor 标识启动委托的管理员或机器
	Actor string
	// Name 包含提供程序应用程序的显示名称
	Name string
	// AppID 标识提供方应用
	AppID string
}

// WechatDelegationLaunch 描述启动页面或意图拒绝的情况
type WechatDelegationLaunch struct {
	// Subject 标识相关的委托信息
	Subject DelegationSubject
	// URL 是否为提供方目标
	URL string
	// Rejection 记录为何无法接受启动意图
	Rejection error
}

// DelegatedPlatformGrant 携带用于接收委托授权的回调证据
type DelegatedPlatformGrant struct {
	// Platform 选择发出代码的提供方
	Platform string
	// State 标识待处理的委托
	State string
	// Code 一次性提供方授权码
	Code string
	// Address 在审计事件中记录回调来源
	Address string
}

// ValidDelegationState 验证平台的授权状态和令牌
func ValidDelegationState(value string) bool {
	if len(value) != 43 {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}
