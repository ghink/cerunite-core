package auditevent

// groups 列出所有记录下的审计事件，标题为“管理员发现”
var groups = []Group{
	{ID: "account", chinese: "账号自助", english: "Account self-service", Events: accountEvents},
	{ID: "authentication", chinese: "登录与验证", english: "Sign-in and verification", Events: authenticationEvents},
	{ID: "personal_access", chinese: "个人访问令牌调用", english: "Personal access token use", Events: personalAccessEvents},
	{ID: "authorisation", chinese: "应用授权", english: "Application access", Events: authorisationEvents},
	{ID: "platform_identity", chinese: "平台身份", english: "Platform identities", Events: platformIdentityEvents},
	{ID: "user_administration", chinese: "用户管理", english: "User administration", Events: userAdministrationEvents},
	{ID: "application_administration", chinese: "应用管理", english: "Application administration", Events: applicationAdministrationEvents},
	{ID: "instance_administration", chinese: "实例配置", english: "Instance configuration", Events: instanceAdministrationEvents},
	{ID: "management_interface", chinese: "管理接口", english: "Management API", Events: managementInterfaceEvents},
	{ID: "refusal", chinese: "被拒绝的请求", english: "Refused requests", Events: refusalEvents},
}

// accountEvents 列出账号持有人对账号本身的操作行为
var accountEvents = []Definition{
	recorded(AccountProfileUpdated, TargetUser, "修改个人资料", "Profile updated"),
	recorded(AccountAvatarUploaded, TargetUser, "上传头像", "Avatar uploaded"),
	recorded(AccountAvatarRemoved, TargetUser, "移除头像", "Avatar removed"),
	recorded(AccountPasswordChange, TargetUser, "修改密码", "Password changed"),
	recorded(AccountContactChange, TargetUser, "更换登录邮箱或手机号", "Sign-in email address or phone number changed"),
	recorded(AccountTOTPEnable, TargetUser, "开启二步验证", "Two-step verification turned on"),
	recorded(AccountTOTPDisable, TargetUser, "关闭二步验证", "Two-step verification turned off"),
	recorded(AccountRecoveryRegenerated, TargetUser, "重新生成恢复码", "Recovery codes regenerated"),
	recorded(AccountPasskeyAdd, TargetUser, "添加通行密钥", "Passkey added"),
	recorded(AccountPasskeyDelete, TargetUser, "移除通行密钥", "Passkey removed"),
	recorded(AccountSessionRevoke, TargetUser, "退出一台设备", "Device signed out"),
	recorded(AccountLogoutAll, TargetUser, "退出所有设备", "All devices signed out"),
	recorded(AccountPersonalTokenCreated, TargetUser, "创建个人访问令牌", "Personal access token created"),
	recorded(AccountPersonalTokenRotated, TargetUser, "轮换个人访问令牌", "Personal access token rotated"),
	recorded(AccountPersonalTokenRevoked, TargetUser, "撤销个人访问令牌", "Personal access token revoked"),
	recorded(AccountDeletionRequested, TargetUser, "提交注销申请", "Deletion request submitted"),
	recorded(AccountDeletionWithdrawn, TargetUser, "撤回注销申请", "Deletion request withdrawn"),
	recorded(AccountDeleted, TargetUser, "账号已注销", "Account deleted"),
}

// authenticationEvents 列出账号持有人如何登录并证明身份
var authenticationEvents = []Definition{
	recorded(AuthRegister, TargetUser, "注册账号", "Account registered"),
	signIn(AuthLogin, TargetUser, "登录", "Signed in"),
	recorded(AuthTemporaryAccessLogin, TargetUser, "使用临时密码登录", "Signed in with a temporary password"),
	recorded(AuthLogout, TargetUser, "退出登录", "Signed out"),
	recorded(AuthLinkRequested, TargetUser, "请求邮件链接", "Email link requested"),
	recorded(AuthLinkRedeemed, TargetUser, "使用邮件链接登录", "Signed in with an email link"),
	recorded(AuthPasswordReset, TargetUser, "通过找回流程重置密码", "Password reset through account recovery"),
	recorded(AuthReauthenticated, TargetUser, "重新验证身份", "Identity verified again"),
	recorded(AuthRecoveryCodeUsed, TargetUser, "使用恢复码", "Recovery code used"),
	recorded(AuthMfaLocked, TargetUser, "二步验证因连续失败被锁定", "Two-step verification locked after repeated failures"),
	recorded(AuthReauthenticationLocked, TargetUser, "密码重新验证因连续失败被锁定",
		"Password verification locked after repeated failures"),
}

// personalAccessEvents 列出使用个人访问令牌的目的
var personalAccessEvents = []Definition{
	recorded(PersonalProfileRead, TargetUser, "通过令牌读取个人资料", "Profile read with a token"),
	recorded(PersonalSessionsRead, TargetUser, "通过令牌读取登录设备", "Devices read with a token"),
	recorded(PersonalSessionRevoked, TargetUser, "通过令牌退出一台设备", "Device signed out with a token"),
	recorded(PersonalAppsRead, TargetUser, "通过令牌读取应用授权", "Application access read with a token"),
	recorded(PersonalAppRevoked, TargetUser, "通过令牌撤销应用授权", "Application access revoked with a token"),
}

// authorisationEvents 列出关于应用访问账号的决策
var authorisationEvents = []Definition{
	recorded(OIDCConsent, TargetApplication, "同意应用授权", "Application access granted"),
	refused(OIDCDenied, TargetApplication, "拒绝应用授权", "Application access refused"),
	recorded(OIDCConsentRevoked, TargetApplication, "撤销应用授权", "Application access revoked"),
	recorded(OIDCDeviceApproved, TargetApplication, "同意设备登录", "Device sign-in approved"),
	recorded(OIDCDeviceDenied, TargetApplication, "拒绝设备登录", "Device sign-in refused"),
	recorded(OIDCDeviceRedeemed, TargetApplication, "设备完成登录", "Device sign-in completed"),
	recorded(OIDCDynamicMetadataChanged, TargetDynamicApplication, "动态应用的元数据已变更", "Dynamic application metadata changed"),
	recorded(OIDCDynamicMetadataExpired, TargetDynamicApplication, "动态应用的元数据已过期", "Dynamic application metadata expired"),
	recorded(OIDCDynamicMetadataMismatch, TargetDynamicApplication, "动态应用的元数据不一致",
		"Dynamic application metadata mismatch"),
}

// platformIdentityEvents 列出小程序的登录方式以及平台对连接的授权情况
var platformIdentityEvents = []Definition{
	signIn(IdentityMiniLogin, TargetPlatformIdentity, "小程序登录", "Signed in from a mini-program"),
	recorded(IdentityMiniLinked, TargetPlatformIdentity, "关联小程序身份", "Mini-program identity linked"),
	recorded(IdentityMiniUnlinked, TargetPlatformIdentity, "解除小程序身份", "Mini-program identity unlinked"),
	recorded(IdentityMiniCancelled, TargetRequest, "取消小程序登录", "Mini-program sign-in cancelled"),
	recorded(IdentityPlatformAuthorised, TargetPlatformConnection, "小程序授权完成", "Mini-program authorisation completed"),
	refused(IdentityPlatformAuthorisationFailed, TargetPlatformConnection, "小程序授权未完成", "Mini-program authorisation failed"),
	recorded(IdentityPlatformRevoked, TargetPlatformConnection, "平台撤销小程序授权",
		"Mini-program authorisation revoked by the platform"),
}

// userAdministrationEvents 列出管理员或管理凭据对账号的作用
var userAdministrationEvents = []Definition{
	recorded(AdminUserCreated, TargetUser, "创建用户", "User created"),
	recorded(AdminInvitationSent, TargetInvitation, "发送注册邀请", "Registration invitation sent"),
	recorded(AdminInvitationRevoked, TargetInvitation, "撤销注册邀请", "Registration invitation revoked"),
	recorded(AdminUserUpdated, TargetUser, "修改用户资料", "User updated"),
	recorded(AdminUserContactUpdated, TargetUser, "修改用户的登录邮箱或手机号", "User's sign-in email address or phone number changed"),
	recorded(AdminUserAvatarUploaded, TargetUser, "上传用户头像", "User's avatar uploaded"),
	recorded(AdminUserAvatarRemoved, TargetUser, "移除用户头像", "User's avatar removed"),
	recorded(AdminUserDisabled, TargetUser, "停用用户", "User disabled"),
	recorded(AdminUserEnabled, TargetUser, "启用用户", "User enabled"),
	recorded(AdminUserDeleted, TargetUser, "删除用户", "User deleted"),
	recorded(AdminGrant, TargetUser, "授予管理员权限", "Administrator access granted"),
	recorded(AdminRevoke, TargetUser, "撤销管理员权限", "Administrator access removed"),
	recorded(AdminUserPasswordReset, TargetUser, "重置用户密码", "User's password reset"),
	recorded(AdminUserPasswordLinkSent, TargetUser, "发送密码设置链接", "Password link sent to the user"),
	recorded(AdminUserTemporaryPasswordSet, TargetUser, "设置临时密码", "Temporary password set"),
	recorded(AdminUserTemporaryPasswordRevoked, TargetUser, "撤销临时密码", "Temporary password revoked"),
	recorded(AdminUserTOTPPaused, TargetUser, "暂停用户的二步验证", "User's two-step verification paused"),
	recorded(AdminUserTOTPResumed, TargetUser, "恢复用户的二步验证", "User's two-step verification resumed"),
	recorded(AdminUserTOTPRemoved, TargetUser, "移除用户的二步验证", "User's two-step verification removed"),
	recorded(AdminUserPasskeyRemoved, TargetUser, "移除用户的通行密钥", "User's passkey removed"),
	recorded(AdminUserRecoveryRemoved, TargetUser, "清除用户的恢复码", "User's recovery codes cleared"),
	recorded(AdminUserSessionRevoked, TargetUser, "让用户的一台设备退出", "User's device signed out"),
	recorded(AdminUserSessionsRevoked, TargetUser, "让用户的所有设备退出", "All of the user's devices signed out"),
	recorded(AdminUserConsentRevoked, TargetUser, "撤销用户的应用授权", "User's application access revoked"),
	recorded(AdminUserIdentityUnlinked, TargetUser, "解除用户的平台身份", "User's platform identity unlinked"),
	recorded(AdminIdentifierUnlocked, TargetUser, "解除登录标识锁定", "Sign-in identifier unlocked"),
	recorded(AdminAccountDeletionApproved, TargetUser, "通过注销申请", "Deletion request approved"),
	recorded(AdminAccountDeletionRejected, TargetUser, "驳回注销申请", "Deletion request rejected"),
	recorded(AdminImpersonationCreated, TargetUser, "签发模拟访问票据", "Impersonation ticket issued"),
	recorded(AdminImpersonationRedeemed, TargetUser, "使用模拟访问票据", "Impersonation ticket used"),
	recorded(AdminImpersonationRevoked, TargetUser, "撤销模拟访问", "Impersonation access revoked"),
}

// applicationAdministrationEvents 列出对应用及其小程序连接的更改
var applicationAdministrationEvents = []Definition{
	recorded(AdminClientCreated, TargetApplication, "创建应用", "Application created"),
	recorded(AdminClientUpdated, TargetApplication, "修改应用", "Application updated"),
	recorded(AdminClientSecretRotated, TargetApplication, "轮换应用密钥", "Application secret rotated"),
	recorded(AdminClientDeleted, TargetApplication, "删除应用", "Application deleted"),
	recorded(AdminDynamicClientBlocked, TargetDynamicApplication, "阻断动态应用", "Dynamic application blocked"),
	recorded(AdminDynamicClientUnblocked, TargetDynamicApplication, "解除动态应用阻断", "Dynamic application unblocked"),
	recorded(AdminDynamicClientDeleted, TargetDynamicApplication, "删除动态应用登记", "Dynamic application registration deleted"),
	recorded(AdminMiniDirectSaved, TargetPlatformConnection, "保存小程序凭据", "Mini-program credentials saved"),
	recorded(AdminPlatformConnectionCreated, TargetPlatformConnection, "创建小程序连接", "Mini-program connection created"),
	recorded(AdminPlatformAuthorisationStarted, TargetPlatformConnection, "发起小程序授权", "Mini-program authorisation started"),
	recorded(AdminPlatformConnectionActivated, TargetPlatformConnection, "启用小程序连接", "Mini-program connection activated"),
	recorded(AdminPlatformConnectionDisconnected, TargetPlatformConnection, "断开小程序连接", "Mini-program connection disconnected"),
	recorded(AdminPlatformConnectionDeleted, TargetPlatformConnection, "删除小程序连接", "Mini-program connection deleted"),
}

// instanceAdministrationEvents 列出实例、其连接器及其凭据的更改
var instanceAdministrationEvents = []Definition{
	recorded(AdminSettingsUpdated, TargetInstance, "修改实例设置", "Instance settings updated"),
	recorded(AdminSigningKeysReloadAuthorised, TargetInstance, "重新加载登录密钥", "Sign-in keys reloaded"),
	recorded(AdminConnectorSaved, TargetConnector, "保存连接器", "Connector saved"),
	recorded(AdminConnectorDeleted, TargetConnector, "删除连接器", "Connector deleted"),
	recorded(AdminWebhookTest, TargetConnector, "测试事件通知", "Event notification tested"),
	recorded(AdminNotificationTest, TargetInstance, "测试邮件投递", "Email delivery tested"),
	recorded(AdminSMSNotificationTest, TargetInstance, "测试短信投递", "SMS delivery tested"),
	recorded(AdminDeliveryRetried, TargetDelivery, "重新投递", "Delivery retried"),
	recorded(AdminManagementCredentialCreated, TargetManagementCredential, "创建机器管理凭证", "Management credential created"),
	recorded(AdminManagementCredentialRotated, TargetManagementCredential, "轮换机器管理凭证", "Management credential rotated"),
	recorded(AdminManagementCredentialRevoked, TargetManagementCredential, "撤销机器管理凭证", "Management credential revoked"),
}

// managementInterfaceEvents 列出管理凭据的使用情况
var managementInterfaceEvents = []Definition{
	recorded(ManagementTokenIssued, TargetManagementCredential, "签发管理接口令牌", "Management API token issued"),
	recorded(ManagementTokenRevoked, TargetManagementCredential, "撤销管理接口令牌", "Management API token revoked"),
	recorded(ManagementRead, TargetNone, "通过管理接口读取数据", "Data read through the management API"),
}

// refusalEvents 列出实例在采取任何行动之前拒绝的请求
var refusalEvents = []Definition{
	refused(AuthRejected, TargetUser, "登录或验证被拒绝", "Sign-in or verification refused"),
	refused(OIDCRejected, TargetNone, "授权协议请求被拒绝", "Authorisation protocol request refused"),
	refused(PersonalRejected, TargetUser, "个人访问令牌请求被拒绝", "Personal access token request refused"),
	refused(ManagementRejected, TargetUser, "管理接口请求被拒绝", "Management API request refused"),
	refused(APIRejected, TargetUser, "接口请求被拒绝", "API request refused"),
	refused(SecurityRateLimited, TargetUser, "请求被限流", "Request rate limited"),
}
