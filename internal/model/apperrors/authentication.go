package apperrors

// ErrAccountAlreadyExists 为已经拥有账号的联系人识别一个注册信息
var ErrAccountAlreadyExists = newFault("account_already_exists", KindConflict, "account already exists")

// ErrAccountDeletionConfirmation 提交删除请求但未确认匹配的 UID
var ErrAccountDeletionConfirmation = newFault("account_deletion_confirmation", KindInvalid, "account deletion confirmation required")

// ErrAdministratorFactorRequired 报告称，管理员登录需要已注册的 TOTP 验证因素或通行密钥
var ErrAdministratorFactorRequired = newFault("administrator_factor_required", KindForbidden, "administrator login requires totp or a passkey")

// ErrAdministratorPasskeyRequired 注释：验证管理员在移除 TOTP 之前必须保留一个通行密钥
var ErrAdministratorPasskeyRequired = newFault("administrator_passkey_required", KindConflict, "passkey required before disabling administrator totp")

// ErrApplicationLoginExpired 标识已过期的应用登录请求
var ErrApplicationLoginExpired = newFault("application_login_expired", KindInvalid, "application login request expired")

// ErrAuthenticationDenied 报告被拒绝的会话或账号身份验证凭证
var ErrAuthenticationDenied = newFault("authentication_denied", KindUnauthenticated, "authentication failed")

// ErrAuthenticationLocked 标识一个暂时被锁定的登录标识符
var ErrAuthenticationLocked = newFault("authentication_locked", KindRateLimited, "authentication identifier locked")

// ErrAuthenticationRateLimited 报告称当前的身份验证尝试超过了配置的限额
var ErrAuthenticationRateLimited = newFault("authentication_rate_limited", KindRateLimited, "too many attempts")

// ErrAuthenticationRequired 报告称该操作需要一个账号会话
var ErrAuthenticationRequired = newFault("authentication_required", KindUnauthenticated, "authentication required")

// ErrAuthenticationVerification 报告被拒绝或过期的认证质询
var ErrAuthenticationVerification = newFault("authentication_verification", KindInvalid, "authentication failed or verification expired")

// ErrAvatarURLInvalid 报告无效的头像地址或无法使用的账号图片
var ErrAvatarURLInvalid = newFault("avatar_url_invalid", KindInvalid, "avatar address is invalid or unavailable")

// ErrBrandImageURLInvalid 报告称，某个品牌形象链接的 HTTPS 地址验证失败
var ErrBrandImageURLInvalid = newFault("brand_image_url_invalid", KindInvalid, "brand images must use https urls")

// ErrBrandTextInvalid 报告称某个实例品牌名称或标语未通过文本验证
var ErrBrandTextInvalid = newFault("brand_text_invalid", KindInvalid, "invalid brand name or tagline")

// ErrBreachConnectorRequired 标识一种需要 breach-check 连接器的密码策略
var ErrBreachConnectorRequired = newFault("breach_connector_required", KindConflict, "breach connector required")

// ErrCaptchaInvalid 报告被拒绝或过期的身份验证质询
var ErrCaptchaInvalid = newFault("captcha_invalid", KindInvalid, "invalid or expired human verification")

// ErrCaptchaRequired 报告称，必须先进行人工验证，然后才能执行所请求的操作
var ErrCaptchaRequired = newFault("captcha_required", KindInvalid, "human verification required")

// ErrCaptchaUnavailable 报告称该实例目前无法验证人工质询
var ErrCaptchaUnavailable = newFault("captcha_unavailable", KindUnavailable, "human verification temporarily unavailable")

// ErrContactIdentifierInvalid 报告无效的电子邮件地址或国际电话号码
var ErrContactIdentifierInvalid = newFault("contact_identifier_invalid", KindInvalid, "invalid email or international phone number")

// ErrCredentialNameTooLong 报告超过支持长度的凭据标签
var ErrCredentialNameTooLong = newFault("credential_name_too_long", KindInvalid, "name must contain at most 80 characters")

// ErrDefaultMailTemplateRequired 报告在默认语言中没有验证电子邮件模板
var ErrDefaultMailTemplateRequired = newFault("default_mail_template_required", KindInvalid, "default language mail template required")

// ErrDeletionRequestProcessed 标识已经处理过的删除请求
var ErrDeletionRequestProcessed = newFault("deletion_request_processed", KindConflict, "deletion request already processed")

// ErrDeviceAuthorisationExpired 报告称设备的授权无效或已过期
var ErrDeviceAuthorisationExpired = newFault("device_authorisation_expired", KindInvalid, "device authorisation is invalid or expired")

// ErrDisplayNameInvalid 在允许的长度范围内标识显示名称
var ErrDisplayNameInvalid = newFault("display_name_invalid", KindInvalid, "display name length invalid")

// ErrEmailAccountExists 标识一个已经属于某个账号的电子邮件地址
var ErrEmailAccountExists = newFault("email_account_exists", KindConflict, "email account already exists")

// ErrEmailDeliveryNotConfigured 在配置之前，需要确认需要电子邮件投递的操作
var ErrEmailDeliveryNotConfigured = newFault("email_delivery_not_configured", KindConflict, "email delivery not configured")

// ErrEmailDomainInvalid 报告包含通配符或地址分隔符的注册域条目
var ErrEmailDomainInvalid = newFault("email_domain_invalid", KindInvalid, "enter complete email domains without @ or wildcards")

// ErrIdentitySettingsInvalid 报告被拒绝的品牌认证或账号锁定设置
var ErrIdentitySettingsInvalid = newFault("identity_settings_invalid", KindInvalid, "invalid password policy lockout threshold or brand name")

// ErrLastAdministratorDeletion 报告一次删除尝试，该尝试会影响最终生效的管理员
var ErrLastAdministratorDeletion = newFault("last_administrator_deletion", KindConflict, "last administrator cannot request deletion")

// ErrLastAdministratorFactor 确认管理员最后一次身份验证因素的移除
var ErrLastAdministratorFactor = newFault("last_administrator_factor", KindConflict, "administrator authentication factor required")

// ErrLegalURLInvalid 报告一个无法通过 HTTPS 验证的法律披露链接
var ErrLegalURLInvalid = newFault("legal_url_invalid", KindInvalid, "terms and privacy links must be https urls")

// ErrMailTemplateInvalid 报告一个验证电子邮件模板，该模板的内容验证失败
var ErrMailTemplateInvalid = newFault("mail_template_invalid", KindInvalid, "invalid verification email template")

// ErrOriginalAuthenticationRequired 报告称该操作需要原始账号身份验证
var ErrOriginalAuthenticationRequired = newFault("original_authentication_required", KindForbidden, "original authentication required")

// ErrPasskeyReauthenticationRequired 报告称，通行密钥必须提供一个新的凭证
var ErrPasskeyReauthenticationRequired = newFault("passkey_reauthentication_required", KindForbidden, "use your passkey to authenticate again")

// ErrPasskeyCapacityReached 在注册的通行密钥限制内识别一个账号
var ErrPasskeyCapacityReached = newFault("passkey_capacity_reached", KindConflict, "the account has reached its passkey limit")

// ErrPasswordRecoveryChannelRequired 报告称，密码到期需要配置的恢复路径
var ErrPasswordRecoveryChannelRequired = newFault("password_recovery_channel_required", KindConflict, "password recovery delivery channel required")

// ErrPasswordUnchanged 报告称，提议的替换方案与账号的当前密码相匹配
var ErrPasswordUnchanged = newFault("password_unchanged", KindInvalid, "the new password must differ from the current password")

// ErrRecentAuthenticationRequired 报告称该会话缺乏足够新鲜的凭证以执行所请求的操作
var ErrRecentAuthenticationRequired = newFault("recent_authentication_required", KindForbidden, "recent authentication required")

// ErrRegistrationProfileInvalid 报告一个自注册请求，该请求的显示名称未通过验证
var ErrRegistrationProfileInvalid = newFault("registration_profile_invalid", KindInvalid, "invalid registration profile")

// ErrRegistrationUnavailable 报告称，当前的策略或受众限制阻止了自我注册
var ErrRegistrationUnavailable = newFault("registration_unavailable", KindForbidden, "registration is unavailable")

// ErrRequestInvalid 对未通过验证且未指定具体错误的请求输入进行分类
var ErrRequestInvalid = newFault("request_invalid", KindInvalid, "invalid request")

// ErrSMSTemplateInvalid 对短信模板中被拒绝的设置进行分类
var ErrSMSTemplateInvalid = newFault("sms_template_invalid", KindInvalid, "invalid sms template configuration")

// ErrSecondFactorRequired 报告称，管理员权限提升需要新的验证凭证，且该凭证需来自经过验证的第二种验证因素
var ErrSecondFactorRequired = newFault("second_factor_required", KindForbidden, "second-factor verification required")

// ErrSecurityEmailConnectorRequired 报告称，启用安全电子邮件需要有一个可用的投递路由
var ErrSecurityEmailConnectorRequired = newFault("security_email_connector_required", KindConflict, "configure smtp before enabling security notifications")

// ErrSecuritySMSConnectorRequired 报告称，启用安全短信需要可用的投递路线
var ErrSecuritySMSConnectorRequired = newFault(
	"security_sms_connector_required",
	KindConflict,
	"configure an sms connector before enabling security sms notices",
)

// ErrTOTPAlreadyEnabled 报告一个带有现有 TOTP 验证因素的账号注册尝试
var ErrTOTPAlreadyEnabled = newFault("totp_already_enabled", KindConflict, "totp is already enabled")

// ErrTOTPCodeInvalid 报告了活体认证器注册时的错误代码
var ErrTOTPCodeInvalid = newFault("totp_code_invalid", KindInvalid, "incorrect authenticator code")

// ErrTOTPEnrolmentExpired 报告一个待处理的注册，当前会话无法再确认该注册
var ErrTOTPEnrolmentExpired = newFault("totp_enrolment_expired", KindInvalid, "authenticator enrolment expired")

// ErrTemplateVariableInvalid 在验证电子邮件的主题或正文中发现了一个无法识别的占位符
var ErrTemplateVariableInvalid = newFault("template_variable_invalid", KindInvalid, "template contains unsupported variables")

// ErrUsernameAuthenticationRequired 报告显示更改账号登录名需要新的凭证
var ErrUsernameAuthenticationRequired = newFault("username_authentication_required", KindForbidden, "recent authentication required for username changes")

// ErrUsernameInvalid 报告的登录名称超出了允许的字符集或长度限制
var ErrUsernameInvalid = newFault("username_invalid", KindInvalid, "invalid username format")

// ErrUsernameTaken 在保存请求的登录名称时，出现了唯一性冲突
var ErrUsernameTaken = newFault("username_taken", KindConflict, "username is already in use")

// ErrVerificationDeliveryUnavailable 报告称通知服务无法发送质询
var ErrVerificationDeliveryUnavailable = newFault("verification_delivery_unavailable", KindUnavailable, "verification delivery temporarily unavailable")

// ErrVerificationExpired 对需要调用者重新发起质询的验证失败进行分类
var ErrVerificationExpired = newFault("verification_expired", KindInvalid, "verification failed or expired")

// ErrVerificationPurposeInvalid 在联系人代码请求中报告了不支持的操作
var ErrVerificationPurposeInvalid = newFault("verification_purpose_invalid", KindInvalid, "invalid code purpose")

// ErrEmailInvalid 报告称，某个联系人标识符无法被规范化为一个单一的电子邮件地址
var ErrEmailInvalid = newFault("email_invalid", KindInvalid, "invalid email address")

// ErrPhoneCountryCodeRequired 报告称一个电话联系人标识符缺少国际前缀
var ErrPhoneCountryCodeRequired = newFault("phone_country_code_required", KindInvalid, "international phone country code required")

// ErrPhoneInvalid 报告称，某个电话联系人标识符未能通过国际号码验证
var ErrPhoneInvalid = newFault("phone_invalid", KindInvalid, "invalid phone number")

// ErrSessionUnavailable 标识无法使用的浏览器会话存储
var ErrSessionUnavailable = newFault("session_unavailable", KindUnavailable, "session storage unavailable")
