package auditevent

import (
	"slices"

	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n"
)

// securityEventLabels 将每个可能触发通知的事件映射到其中文和英文描述
var securityEventLabels = map[string][2]string{
	AuthPasswordReset:          {"密码已通过找回流程重置", "Your password was reset through account recovery"},
	AccountPasswordChange:      {"密码已修改", "Your password was changed"},
	AccountContactChange:       {"登录邮箱或手机号已变更", "Your sign-in email address or phone number was changed"},
	AccountTOTPEnable:          {"已启用动态口令验证", "Authenticator app verification was turned on"},
	AccountTOTPDisable:         {"已停用动态口令验证", "Authenticator app verification was turned off"},
	AccountPasskeyAdd:          {"已添加一个通行密钥", "A passkey was added"},
	AccountPasskeyDelete:       {"已移除一个通行密钥", "A passkey was removed"},
	AccountRecoveryRegenerated: {"已重新生成恢复码", "New recovery codes were generated"},
	AuthRecoveryCodeUsed:       {"你的账号使用了一个恢复码", "A recovery code was used for your account"},

	AdminUserPasswordReset:  {"管理员已重置你的密码", "An administrator reset your password"},
	AdminUserContactUpdated: {"管理员已修改你的登录邮箱或手机号", "An administrator changed your sign-in email address or phone number"},
	AdminUserDisabled:       {"管理员已停用你的账号", "An administrator disabled your account"},
	AdminUserEnabled:        {"管理员已重新启用你的账号", "An administrator re-enabled your account"},
	AdminGrant:              {"你的账号已获得管理员权限", "Your account was given administrator access"},
	AdminRevoke:             {"你的账号的管理员权限已被撤销", "Administrator access was removed from your account"},

	AdminUserTemporaryPasswordSet:     {"管理员为你的账号设置了临时密码", "An administrator set a temporary password for your account"},
	AdminUserTemporaryPasswordRevoked: {"管理员已撤销你账号的临时密码", "An administrator revoked the temporary password for your account"},
	AdminUserTOTPPaused:               {"管理员已暂停你的动态口令验证", "An administrator paused your authenticator app verification"},
	AdminUserTOTPResumed:              {"管理员已恢复你的动态口令验证", "An administrator resumed your authenticator app verification"},
	AdminUserTOTPRemoved:              {"管理员已移除动态口令和恢复码", "An administrator removed your authenticator app and recovery codes"},
	AdminUserPasskeyRemoved:           {"管理员已移除一个通行密钥", "An administrator removed a passkey"},
	AdminUserRecoveryRemoved:          {"管理员已移除恢复码", "An administrator removed your recovery codes"},

	AuthMfaLocked: {"第二因素验证因连续失败已暂时锁定，请稍后再试",
		"Second-factor verification temporarily locked after repeated failures; try again later"},
	AuthReauthenticationLocked: {"密码重新认证因连续失败已暂时锁定，请稍后再试",
		"Password reauthentication temporarily locked after repeated failures; try again later"},

	AdminNotificationTest:    {"通知投递测试，账号没有变更", "Notification delivery test; nothing on the account changed"},
	AdminSMSNotificationTest: {"通知投递测试，账号没有变更", "Notification delivery test; nothing on the account changed"},
}

// SecurityNoticeLabel 用接收方的语言描述安全事件，但不提供内部标识符
func SecurityNoticeLabel(locale, event string) string {
	if pair, known := securityEventLabels[event]; known {
		return i18n.Text(locale, pair[0], pair[1])
	}
	return i18n.Text(locale, "账号的安全设置发生了变更", "A security setting on your account was changed")
}

// SecurityNoticeEvents 列出触发安全通知的事件
func SecurityNoticeEvents() []string {
	names := make([]string, 0, len(securityEventLabels)-2)
	for event := range securityEventLabels {
		if event != AdminNotificationTest && event != AdminSMSNotificationTest {
			names = append(names, event)
		}
	}
	slices.Sort(names)
	return names
}
