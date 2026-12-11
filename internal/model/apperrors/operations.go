package apperrors

// ErrAccountAuthenticationRequired 在请求边界处需要有效的账号会话
var ErrAccountAuthenticationRequired = newFault("account_authentication_required", KindUnauthenticated, "account authentication required")

// ErrAccountIdentifierTaken 与另一个账号的登录标识符发生冲突
var ErrAccountIdentifierTaken = newFault("account_identifier_taken", KindConflict, "account identifier already in use")

// ErrAccountSecuritySetupRequired 在账号完成密码或多因素认证设置之前，阻止原生登录
var ErrAccountSecuritySetupRequired = newFault("account_security_setup_required", KindForbidden, "account security setup required")

// ErrAccountSessionExpired 拒绝管理员的操作，该操作对应的账号会话已不再有效
var ErrAccountSessionExpired = newFault("account_session_expired", KindUnauthenticated, "account session expired")

// ErrAdministratorAccessRequired 拒绝没有管理员权限的账号进行权限提升
var ErrAdministratorAccessRequired = newFault("administrator_access_required", KindForbidden, "administrator access required")

// ErrAdministratorAccountDisabled 在账号被禁用时阻止管理员授权
var ErrAdministratorAccountDisabled = newFault("administrator_account_disabled", KindConflict, "enable account before administrator grant")

// ErrAdministratorAuthenticationRequired 在请求边界处需要管理员会话权限
var ErrAdministratorAuthenticationRequired = newFault("administrator_authentication_required", KindForbidden, "administrator authentication required")

// ErrAdministratorCreationRejected 在创建账号时拒绝授予管理员会员资格
var ErrAdministratorCreationRejected = newFault("administrator_creation_rejected", KindInvalid, "ordinary account and mfa required before administrator grant")

// ErrAdministratorEnrolmentRequired 账号注册通行密钥或 TOTP 后方可获得管理员权限
var ErrAdministratorEnrolmentRequired = newFault("administrator_enrolment_required", KindConflict, "totp or passkey enrolment required")

// ErrAdministratorInteractiveRequired 表示管理管理员账号需要有效的浏览器管理会话
var ErrAdministratorInteractiveRequired = newFault("administrator_interactive_required", KindForbidden, "administrator account requires interactive management")

// ErrAdministratorPhoneRequired 需要管理员拥有用于短信测试的电话号码
var ErrAdministratorPhoneRequired = newFault("administrator_phone_required", KindConflict, "administrator phone required")

// ErrAdministratorSelfChangeRejected 阻止管理员仅对自己账号进行的更改
var ErrAdministratorSelfChangeRejected = newFault("administrator_self_change_rejected", KindConflict, "administrator self change rejected")

// ErrAdministratorSessionExpired 当记录的会话或权限过时时，拒绝管理员的操作
var ErrAdministratorSessionExpired = newFault("administrator_session_expired", KindUnauthenticated, "administrator session expired")

// ErrAlipayKeysInvalid 拒绝使用不可用的 RSA2 密钥材料的支付宝连接器
var ErrAlipayKeysInvalid = newFault("alipay_keys_invalid", KindInvalid, "invalid alipay rsa2 keys")

// ErrApplicationCallbackRemoved 在应用注销其回调后，拒绝继续授权
var ErrApplicationCallbackRemoved = newFault("application_callback_removed", KindInvalid, "application callback no longer registered")

// ErrApplicationPolicyInvalid 拒绝不支持的作用域选择或令牌策略值
var ErrApplicationPolicyInvalid = newFault("application_policy_invalid", KindInvalid, "invalid application token policy or scope")

// ErrApplicationRedirectInvalid 拒绝无效的应用重定向注册
var ErrApplicationRedirectInvalid = newFault("application_redirect_invalid", KindInvalid, "invalid application or redirect urls")

// ErrApplicationRegistrationUnavailable 当应用或实例策略禁止原生注册时，阻止账号创建
var ErrApplicationRegistrationUnavailable = newFault("application_registration_unavailable", KindForbidden, "application registration unavailable")

// ErrApplicationTypeImmutable 拒绝更改现有注册的应用类型
var ErrApplicationTypeImmutable = newFault("application_type_immutable", KindInvalid, "application type cannot be changed")

// ErrApplicationUnavailable 报告称授权无法解析符合条件的应用
var ErrApplicationUnavailable = newFault("application_unavailable", KindInvalid, "application unavailable")

// ErrAssociationAccountChanged 在创建本地账号时报告登录标识符冲突
var ErrAssociationAccountChanged = newFault("association_account_changed", KindConflict, "account changed before association")

// ErrAssociationAccountExists 当已验证的标识符已经有一个账号时，拒绝创建原生账号
var ErrAssociationAccountExists = newFault("association_account_exists", KindConflict, "account exists before association")

// ErrAuditExportLimit 拒绝在一次请求中导出超过 10,000 条审计记录
var ErrAuditExportLimit = newFault("audit_export_limit", KindInvalid, "audit export exceeds 10000 records")

// ErrAuthorisationAuthenticationRequired 在接受授权请求之前需要重新登录
var ErrAuthorisationAuthenticationRequired = newFault("authorisation_authentication_required", KindInvalid, "sign in again to complete authorisation")

// ErrAuthorisationRequestExpired 报告一个无法继续恢复的授权请求
var ErrAuthorisationRequestExpired = newFault("authorisation_request_expired", KindInvalid, "authorisation request expired")

// ErrAvatarStorageChanged 如果选定的存储连接器发生变化或被禁用，则拒绝上传头像的确认
var ErrAvatarStorageChanged = newFault("avatar_storage_changed", KindConflict, "avatar storage changed")

// ErrAvatarStorageInUse 删除由头像记录引用的存储连接器的功能
var ErrAvatarStorageInUse = newFault("avatar_storage_in_use", KindConflict, "avatar storage in use")

// ErrAvatarStorageTransfer 标识失败的头像存储转移
var ErrAvatarStorageTransfer = newFault("avatar_storage_transfer", KindUpstream, "avatar storage transfer failed")

// ErrAvatarStorageUnavailable 报告未能完成的头像存储操作
var ErrAvatarStorageUnavailable = newFault("avatar_storage_unavailable", KindUnavailable, "avatar storage unavailable")

// ErrAvatarUploadLimit 防止账号开启另一个待处理的头像上传
var ErrAvatarUploadLimit = newFault("avatar_upload_limit", KindRateLimited, "pending avatar upload limit reached")

// ErrAvatarUploadNotConfigured 在创建上传操作之前，需要启用头像存储连接器
var ErrAvatarUploadNotConfigured = newFault("avatar_upload_not_configured", KindConflict, "avatar uploads not configured")

// ErrCSRFInvalid 拒绝一个浏览器变更，其 CSRF 凭证与会话不匹配
var ErrCSRFInvalid = newFault("csrf_invalid", KindForbidden, "invalid csrf token")

// ErrClientHeaderRequired 需要在浏览器 API 请求中使用 Web 客户端标记
var ErrClientHeaderRequired = newFault("client_header_required", KindForbidden, "client header required")

// ErrConfidentialApplicationRequired 限制应用密钥轮换仅适用于机密客户端
var ErrConfidentialApplicationRequired = newFault("confidential_application_required", KindInvalid, "confidential application required")

// ErrConnectorCapabilityInUse 阻止为独占能力启用第二个连接器
var ErrConnectorCapabilityInUse = newFault("connector_capability_in_use", KindConflict, "connector capability already enabled")

// ErrConnectorChanged 根据过时的连接器版本报告编辑或删除操作
var ErrConnectorChanged = newFault("connector_changed", KindConflict, "connector changed")

// ErrConnectorCredentialsUnavailable 报告无法打开的连接器凭据
var ErrConnectorCredentialsUnavailable = newFault("connector_credentials_unavailable", KindUnavailable, "connector credentials unavailable")

// ErrConnectorEnabled 在连接器启用状态下，防止其被删除
var ErrConnectorEnabled = newFault("connector_enabled", KindConflict, "disable connector before deletion")

// ErrConnectorLimit 在配置容量达到后，阻止添加连接器
var ErrConnectorLimit = newFault("connector_limit", KindConflict, "connector limit reached")

// ErrConsentDecisionRequired 在继续授权同意流程之前，需要获得支持性的决定
var ErrConsentDecisionRequired = newFault("consent_decision_required", KindInvalid, "consent decision required")

// ErrContactOwnershipRequired 在管理员保存账号之前，需要确认联系人的所有权
var ErrContactOwnershipRequired = newFault("contact_ownership_required", KindInvalid, "contact ownership confirmation required")

// ErrContactRegistrationUnavailable 拒绝被注册策略禁止的联系地址
var ErrContactRegistrationUnavailable = newFault("contact_registration_unavailable", KindForbidden, "contact registration unavailable")

// ErrContactRequired 防止在没有电子邮件地址或电话号码的情况下保存账号
var ErrContactRequired = newFault("contact_required", KindInvalid, "email or phone required")

// ErrCustomDataInvalid 拒绝大小限制内的非 JSON 对象的账号自定义数据
var ErrCustomDataInvalid = newFault("custom_data_invalid", KindInvalid, "custom data must be a json object within 16 kib")

// ErrDelegatedApplicationsConnected 通过尚未被撤销的委托连接移除平台连接器
var ErrDelegatedApplicationsConnected = newFault("delegated_applications_connected", KindConflict, "delegated applications still connected")

// ErrDeletionApprovalConfirmation 需要账号 UID 来确认删除请求的批准
var ErrDeletionApprovalConfirmation = newFault("deletion_approval_confirmation", KindInvalid, "account deletion approval confirmation required")

// ErrDeletionDecisionInvalid 在没有有效的批准或拒绝决定的情况下，拒绝删除审查
var ErrDeletionDecisionInvalid = newFault("deletion_decision_invalid", KindInvalid, "invalid deletion review decision")

// ErrDeletionReasonInvalid 在删除拒绝原因中排除不允许的控制或格式字符
var ErrDeletionReasonInvalid = newFault("deletion_reason_invalid", KindInvalid, "invalid deletion rejection reason")

// ErrDeletionReasonLengthInvalid 需要一个 1 到 1000 个有效字符的删除拒绝原因
var ErrDeletionReasonLengthInvalid = newFault("deletion_reason_length_invalid", KindInvalid, "deletion rejection reason must contain 1 to 1000 characters")

// ErrDeletionReviewRequired 在删除请求等待正式审核期间，阻止普通账号的删除操作
var ErrDeletionReviewRequired = newFault("deletion_review_required", KindConflict, "pending account deletion review required")

// ErrDeletionStatusInvalid 拒绝不支持的删除请求状态过滤器
var ErrDeletionStatusInvalid = newFault("deletion_status_invalid", KindInvalid, "invalid deletion request status")

// ErrDeliveryRetryRejected 只允许重试失败的后台投递任务
var ErrDeliveryRetryRejected = newFault("delivery_retry_rejected", KindConflict, "only failed queued deliveries can be retried")

// ErrDirectPlatformCredentialsRequired 指导直接连接的小程序向应用管理发送凭据更新
var ErrDirectPlatformCredentialsRequired = newFault(
	"direct_platform_credentials_required",
	KindConflict,
	"direct platform credentials require application management",
)

// ErrDisplayNameTooLong 拒绝超过配置字符限制的账号显示名称
var ErrDisplayNameTooLong = newFault("display_name_too_long", KindInvalid, "display name exceeds 80 characters")

// ErrDynamicApplicationChanged 基于过时的动态应用版本，拒绝管理操作
var ErrDynamicApplicationChanged = newFault("dynamic_application_changed", KindConflict, "dynamic application version changed")

// ErrDynamicMetadataReadOnly 阻止对发现的客户端元数据进行通用应用编辑和删除操作
var ErrDynamicMetadataReadOnly = newFault("dynamic_metadata_read_only", KindInvalid, "dynamic application metadata read only")

// ErrEnabledPublicApplicationRequired 限制平台连接注册仅限于启用的本地公共应用
var ErrEnabledPublicApplicationRequired = newFault("enabled_public_application_required", KindInvalid, "enabled public application required")

// ErrImageContentTypeRequired 在头像上传请求中需要提供 application/octet-stream 类型的数据
var ErrImageContentTypeRequired = newFault("image_content_type_required", KindUnsupportedMedia, "binary image request required")

// ErrImageProcessingBusy 报告称，上传过程中没有可用的图像处理能力
var ErrImageProcessingBusy = newFault("image_processing_busy", KindRateLimited, "image processing busy")

// ErrInvitationEmailExists 阻止向已与账号关联的地址发送邀请
var ErrInvitationEmailExists = newFault("invitation_email_exists", KindConflict, "invitation email already registered")

// ErrJSONContentTypeRequired 在 API 请求中要求使用具有结构化体的 JSON 数据
var ErrJSONContentTypeRequired = newFault("json_content_type_required", KindUnsupportedMedia, "json request required")

// ErrLastAdministratorRequired 阻止移除实例的最终启用管理员
var ErrLastAdministratorRequired = newFault("last_administrator_required", KindConflict, "enabled administrator required")

// ErrManagementCredentialLimit 当实例达到其活跃管理凭据限制时，防止创建新的凭据
var ErrManagementCredentialLimit = newFault("management_credential_limit", KindConflict, "active management credential limit reached")

// ErrNativeInteractionChanged 当待处理的原生交互已被取代时，拒绝关联
var ErrNativeInteractionChanged = newFault("native_interaction_changed", KindConflict, "native interaction changed")

// ErrNativeLoginExpired 报告一个无法从其处理程序恢复的本地登录请求
var ErrNativeLoginExpired = newFault("native_login_expired", KindInvalid, "mini-program login invalid or expired")

// ErrNativePlatformLoginRejected 报告未能验证小程序平台的登录凭证
var ErrNativePlatformLoginRejected = newFault("native_platform_login_rejected", KindInvalid, "platform login could not be verified")

// ErrOriginUntrusted 拒绝来自配置信任边界之外的源地的浏览器 API 请求
var ErrOriginUntrusted = newFault("origin_untrusted", KindForbidden, "untrusted origin")

// ErrPersonalPasswordRecoveryRequired 指示管理员通过账号恢复流程重置自己的密码
var ErrPersonalPasswordRecoveryRequired = newFault("personal_password_recovery_required", KindConflict, "personal password recovery required")

// ErrPersonalTokenLimit 在账号可用的令牌数量上，防止再发放新的个人令牌
var ErrPersonalTokenLimit = newFault("personal_token_limit", KindConflict, "active personal token limit reached")

// ErrPlatformAppIDMismatch 报告显示，验证后的平台授权信息与已注册的应用 ID 不匹配
var ErrPlatformAppIDMismatch = newFault("platform_app_id_mismatch", KindConflict, "platform appid mismatch")

// ErrPlatformAppIDRegistered 防止另一个平台连接已经拥有的 AppID
var ErrPlatformAppIDRegistered = newFault("platform_app_id_registered", KindConflict, "platform appid already registered")

// ErrPlatformApplicationInUse 阻止在连接状态下更改标识平台应用的连接器设置
var ErrPlatformApplicationInUse = newFault("platform_application_in_use", KindConflict, "platform application in use")

// ErrPlatformApplicationUnavailable 报告与平台连接相关联的缺失或禁用应用
var ErrPlatformApplicationUnavailable = newFault("platform_application_unavailable", KindConflict, "platform application unavailable")

// ErrPlatformAuthorisationChanged 当提交的 AppID 或权限版本不再与授权信息匹配时，拒绝激活
var ErrPlatformAuthorisationChanged = newFault("platform_authorisation_changed", KindConflict, "platform authorisation or appid changed")

// ErrPlatformAuthorisationConnected 在现有连接被授权或处于活动状态的情况下，防止创建新的授权
var ErrPlatformAuthorisationConnected = newFault("platform_authorisation_connected", KindConflict, "disconnect current platform authorisation first")

// ErrPlatformAuthorisationCredentialsUnavailable 报告称存储的平台授权无法被打开以进行验证
var ErrPlatformAuthorisationCredentialsUnavailable = newFault(
	"platform_authorisation_credentials_unavailable",
	KindConflict,
	"platform authorisation credentials unavailable",
)

// ErrPlatformAuthorisationStateChanged 如果在上游验证过程中授权信息发生变化，则拒绝持久化激活状态
var ErrPlatformAuthorisationStateChanged = newFault("platform_authorisation_state_changed", KindConflict, "platform authorisation state changed")

// ErrPlatformAuthorisationUnavailable 报告无法获取可用的平台授权启动 URL
var ErrPlatformAuthorisationUnavailable = newFault("platform_authorisation_unavailable", KindUnavailable, "platform authorisation unavailable")

// ErrPlatformAuthorisationUnverified 当提供方无法验证存储的授权时，阻止激活
var ErrPlatformAuthorisationUnverified = newFault("platform_authorisation_unverified", KindConflict, "platform authorisation cannot be verified")

// ErrPlatformConfigurationChanged 基于过时的权限版本，拒绝直接连接更新
var ErrPlatformConfigurationChanged = newFault("platform_configuration_changed", KindConflict, "platform configuration changed")

// ErrPlatformConnectionInputInvalid 拒绝格式错误的平台连接注册字段
var ErrPlatformConnectionInputInvalid = newFault("platform_connection_input_invalid", KindInvalid, "invalid platform connection input")

// ErrPlatformConnectionLimit 防止在达到平台连接容量后创建连接
var ErrPlatformConnectionLimit = newFault("platform_connection_limit", KindConflict, "platform connection limit reached")

// ErrPlatformConnectionRetained 保护在应用程序或连接删除时必须保留的平台注册信息
var ErrPlatformConnectionRetained = newFault("platform_connection_retained", KindConflict, "authorised platform connection must be disconnected")

// ErrPlatformConnectionUnavailable 报告配置提供的提供方不再为已注册的组件 AppID 提供服务
var ErrPlatformConnectionUnavailable = newFault("platform_connection_unavailable", KindConflict, "platform connection unavailable")

// ErrPlatformCredentialsInvalid 拒绝无法直接绑定到已注册小程序的平台凭据
var ErrPlatformCredentialsInvalid = newFault("platform_credentials_invalid", KindInvalid, "invalid platform credentials or appid")

// ErrPlatformIdentityImmutable 通过更新防止替换现有连接的平台身份
var ErrPlatformIdentityImmutable = newFault("platform_identity_immutable", KindInvalid, "platform and appid cannot be changed")

// ErrPlatformIdentityLinked 拒绝将已分配给另一个账号的本地身份进行链接
var ErrPlatformIdentityLinked = newFault("platform_identity_linked", KindConflict, "platform identity already linked")

// ErrPlatformNotConfigured 在注册平台连接之前，需要配置一个提供方
var ErrPlatformNotConfigured = newFault("platform_not_configured", KindConflict, "platform not configured")

// ErrPublicApplicationRequired 限制小程序凭据仅用于公共应用
var ErrPublicApplicationRequired = newFault("public_application_required", KindInvalid, "public application required")

// ErrRecentMFARequired 在敏感变更之前，需要新的身份验证以及相应的第二验证因素
var ErrRecentMFARequired = newFault("recent_mfa_required", KindForbidden, "recent authentication and mfa required")

// ErrRecoveryMethodRequired 在提供账号的唯一恢复方式的同时，防止删除身份或联系方式
var ErrRecoveryMethodRequired = newFault("recovery_method_required", KindConflict, "usable recovery method required")

// ErrRequestRateLimited 拒绝超过适用速率或并发限制的请求
var ErrRequestRateLimited = newFault("request_rate_limited", KindRateLimited, "too many requests")

// ErrSearchTextTooLong 拒绝超过支持长度的目录搜索文本
var ErrSearchTextTooLong = newFault("search_text_too_long", KindInvalid, "search text too long")

// ErrSigningKeyReloadFailed 报告称无法准备或重新加载 OIDC 签名密钥
var ErrSigningKeyReloadFailed = newFault("signing_key_reload_failed", KindConflict, "signing key reload failed")

// ErrStorageLocationInUse 在现有头像仍然引用连接器的情况下，保护存储位置设置
var ErrStorageLocationInUse = newFault("storage_location_in_use", KindConflict, "storage location in use")

// ErrTOTPNotEnabled 当账号没有 TOTP 注册时，防止暂停 TOTP 生成
var ErrTOTPNotEnabled = newFault("totp_not_enabled", KindConflict, "totp not enabled")

// ErrTemporaryAccessAccountDisabled 阻止为被禁用的账号发放临时支持访问权限
var ErrTemporaryAccessAccountDisabled = newFault("temporary_access_account_disabled", KindConflict, "enable account before temporary access")

// ErrTemporaryAccessDurationInvalid 拒绝在允许的分钟数范围之外的临时支持访问
var ErrTemporaryAccessDurationInvalid = newFault("temporary_access_duration_invalid", KindInvalid, "temporary access duration must be 1 to 1440 minutes")

// ErrTemporaryPasswordLengthInvalid 拒绝超过允许字节长度的临时密码
var ErrTemporaryPasswordLengthInvalid = newFault("temporary_password_length_invalid", KindInvalid, "temporary password must contain 12 to 128 bytes")

// ErrTimestampInvalid 拒绝无法按 RFC3339 格式解析的审计过滤器时间戳
var ErrTimestampInvalid = newFault("timestamp_invalid", KindInvalid, "timestamp must use rfc3339")

// ErrUserDeletionConfirmation 在管理员删除账号之前，需要明确确认
var ErrUserDeletionConfirmation = newFault("user_deletion_confirmation", KindInvalid, "user deletion confirmation required")

// ErrUserFilterInvalid 拒绝不支持的账号目录过滤器或排序规则
var ErrUserFilterInvalid = newFault("user_filter_invalid", KindInvalid, "invalid user filter")

// ErrUserNotFound 报告称，某个账号查找或变更操作未能找到目标账号
var ErrUserNotFound = newFault("user_not_found", KindNotFound, "user not found")

// ErrUserProfileChanged 基于在操作中发生变化的个人资料，拒绝账号更新
var ErrUserProfileChanged = newFault("user_profile_changed", KindConflict, "user profile changed")

// ErrVerificationDeliveryLimited 报告称，本地联系验证已达到其投递限制
var ErrVerificationDeliveryLimited = newFault("verification_delivery_limited", KindRateLimited, "verification code delivery limited")

// ErrVerifiedEmailAccountRequired 在发送密码链接之前，需要拥有一个启用的账号，并且该账号拥有经过验证的电子邮件地址
var ErrVerifiedEmailAccountRequired = newFault("verified_email_account_required", KindConflict, "enabled account with verified email required")

// ErrWeChatCredentialsInvalid 拒绝包含不可用的微信凭据的配置
var ErrWeChatCredentialsInvalid = newFault("we_chat_credentials_invalid", KindInvalid, "invalid wechat platform credentials")

// ErrWebhookNotEnabled 除非目标是一个启用的 Webhook 连接器，否则会阻止 Webhook 测试排队
var ErrWebhookNotEnabled = newFault("webhook_not_enabled", KindConflict, "webhook not enabled")

// ErrAccountAudienceRequired 标识需要账号会话受众的操作
var ErrAccountAudienceRequired = newFault("account_audience_required", KindForbidden, "account session audience required")

// ErrMessageRoutesInvalid 标识无效的投递目的或连接器分配
var ErrMessageRoutesInvalid = newFault("message_routes_invalid", KindInvalid, "invalid message connector assignment")

// ErrMessageConnectorReferenced 标识仍被分配给消息投递的连接器
var ErrMessageConnectorReferenced = newFault("message_connector_referenced", KindConflict, "connector assigned to message delivery")

// ErrAuditPersistence 标识无法存储的审计记录
var ErrAuditPersistence = newFault("audit_persistence", KindUnavailable, "audit persistence unavailable")

// ErrDeliveryQueue 标识失败的投递队列操作
var ErrDeliveryQueue = newFault("delivery_queue", KindUnavailable, "delivery queue unavailable")
