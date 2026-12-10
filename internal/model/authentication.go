package model

import (
	"slices"
	"strings"
)

// AuthenticationFactor 独立于会话显示标签，独立验证证据
type AuthenticationFactor string

const (
	// FactorPassword 确认当前账号密码的知晓情况
	FactorPassword AuthenticationFactor = "password"
	// FactorEmailCode 标识过的单次使用电子邮件代码
	FactorEmailCode AuthenticationFactor = "email_code"
	// FactorSMSCode 标识过的单次使用短信验证码
	FactorSMSCode AuthenticationFactor = "sms_code"
	// FactorEmailLink 标识过的单次使用电子邮件链接
	FactorEmailLink AuthenticationFactor = "email_link"
	// FactorPasskey 通过用户存在状态来识别已验证的 WebAuthn 断言
	FactorPasskey AuthenticationFactor = "passkey"
	// FactorTOTP 标识经过验证的认证器时间间隔
	FactorTOTP AuthenticationFactor = "totp"
	// FactorRecoveryCode 标识一个已使用的账号恢复代码
	FactorRecoveryCode AuthenticationFactor = "recovery_code"
	// FactorWeChat 标识已验证的微信原生身份
	FactorWeChat AuthenticationFactor = "wechat"
	// FactorAlipay 标识已验证的支付宝原生身份
	FactorAlipay AuthenticationFactor = "alipay"
	// FactorDelegation 无需目标用户身份验证即可识别管理员授权的访问
	FactorDelegation AuthenticationFactor = "delegation"
)

// AuthenticationProof 保存一次身份验证所使用的已验证因素和支持人员访问来源
// 根据这份带版本的验证记录生成显示标签和协议引用
type AuthenticationProof struct {
	// Version 标识所接受的证据格式
	Version int `json:"version"`
	// Primary 记录验证后的第一个因素
	Primary AuthenticationFactor `json:"primary"`
	// Second 记录额外的经过验证的身份验证因素或恢复因素
	Second AuthenticationFactor `json:"second,omitempty"`
	// UserVerified 记录 WebAuthn 用户验证过程，无需猜测其机制
	UserVerified bool `json:"user_verified,omitempty"`
	// TemporaryPassword 记录使用单独的临时支持密码
	TemporaryPassword bool `json:"temporary_password,omitempty"`
	// TOTPPaused 保留临时认证器的来源
	TOTPPaused bool `json:"totp_paused,omitempty"`
}

// NewAuthenticationProof 为已验证的主要因素创建版本化的证据
func NewAuthenticationProof(primary AuthenticationFactor) AuthenticationProof {
	return AuthenticationProof{Version: 1, Primary: primary}
}

// Valid 拒绝未知的验证因素、不受支持的版本以及不一致的凭证属性
func (proof AuthenticationProof) Valid() bool {
	if proof.Version != 1 {
		return false
	}

	switch proof.Primary {
	case FactorPassword, FactorEmailCode, FactorSMSCode, FactorEmailLink, FactorPasskey, FactorWeChat, FactorAlipay, FactorDelegation:
	default:
		return false
	}

	if proof.Second != "" && proof.Second != FactorTOTP && proof.Second != FactorRecoveryCode {
		return false
	}

	if proof.TemporaryPassword && proof.Primary != FactorPassword {
		return false
	}

	if proof.UserVerified && proof.Primary != FactorPasskey {
		return false
	}

	if proof.Primary == FactorDelegation && (proof.Second != "" || proof.TOTPPaused) {
		return false
	}

	return true
}

// HasMFA 报告明确的第二因素或验证过的通行密钥保障
func (proof AuthenticationProof) HasMFA() bool {
	return proof.Valid() && (proof.Second != "" || proof.Primary == FactorPasskey && proof.UserVerified)
}

// HasSupport 报告临时密码或绕过认证器的来源信息
func (proof AuthenticationProof) HasSupport() bool {
	return proof.TemporaryPassword || proof.TOTPPaused
}

// AMR 在无需导出内部支持标签的情况下，获取已注册的协议引用
func (proof AuthenticationProof) AMR() []string {
	if !proof.Valid() {
		return nil
	}

	methods := []string{}

	switch proof.Primary {
	case FactorPassword:
		methods = append(methods, "pwd")
	case FactorEmailCode, FactorEmailLink:
		methods = append(methods, "otp")
	case FactorSMSCode:
		methods = append(methods, "otp", "sms")
	case FactorPasskey:
		methods = append(methods, "pop", "user")
	}

	if proof.Second != "" && !slices.Contains(methods, "otp") {
		methods = append(methods, "otp")
	}

	if proof.HasMFA() {
		methods = append(methods, "mfa")
	}

	return methods
}

// Method 获取一个描述性会话标签，该标签自身没有权限
func (proof AuthenticationProof) Method() string {
	if !proof.Valid() {
		return ""
	}

	primary := string(proof.Primary)

	if proof.TemporaryPassword {
		primary = "temporary-password"
	}

	methods := []string{primary}
	if proof.Second != "" {
		methods = append(methods, string(proof.Second))
	}

	if proof.TOTPPaused {
		methods = append(methods, "totp-paused")
	}

	return strings.Join(methods, "+")
}
