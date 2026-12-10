package apperrors

// ErrConnectorCredentialBindingInvalid 标识与另一个连接器绑定的凭据或缺少密钥映射的凭据
var ErrConnectorCredentialBindingInvalid = newFault("connector_credential_binding_invalid", KindInternal, "connector credential binding invalid")

// ErrAdministratorEmailRequired 当管理员没有电子邮件地址时，阻止测试通知的发送
var ErrAdministratorEmailRequired = newFault("administrator_email_required", KindConflict, "administrator email required")

// ErrCLIAdministratorUsage 标记一个管理员命令，但该命令没有受支持的操作，且账号 UID 无效
var ErrCLIAdministratorUsage = newFault("cli_administrator_usage", KindInvalid, "invalid administrator command usage")

// ErrCLIUsage 标记一个未知的命令或参数，因为请求的命令不接受这些参数
var ErrCLIUsage = newFault("cli_usage", KindInvalid, "invalid command usage")

// ErrCacheInitialisation 在 Redis 缓存准备就绪之前，捕获启动失败
var ErrCacheInitialisation = newFault("cache_initialisation", KindInternal, "cache initialisation failed")

// ErrConfigurationLogLevel 标识一个不受支持的结构化日志记录阈值
var ErrConfigurationLogLevel = newFault("configuration_log_level", KindInternal, "invalid logging level")

// ErrCacheTTLInvalid 标记一个缓存写入，但不设置积极的到期时间
var ErrCacheTTLInvalid = newFault("cache_ttl_invalid", KindInternal, "cache ttl must be positive")

// ErrCacheUnavailable 报告无法完成的 Redis 操作
var ErrCacheUnavailable = newFault("cache_unavailable", KindUnavailable, "cache unavailable")

// ErrCallbackOriginInvalid 用没有可用 HTTP 或 HTTPS 来源的回调标记
var ErrCallbackOriginInvalid = newFault("callback_origin_invalid", KindInvalid, "invalid callback origin")

// ErrCallbackPortInvalid 标记一个位于 TCP 端口范围之外的显式回调端口
var ErrCallbackPortInvalid = newFault("callback_port_invalid", KindInvalid, "invalid callback port")

// ErrClientMetadataAddress 标记一个无法使用验证过的公共地址拨号的元数据主机
var ErrClientMetadataAddress = newFault("client_metadata_address", KindInvalid, "client metadata address not public")

// ErrClientMetadataIdentity 标记那些未声明所请求客户端标识符的元数据
var ErrClientMetadataIdentity = newFault("client_metadata_identity", KindInvalid, "client metadata identifier mismatch")

// ErrClientMetadataInvalid 标记未能通过协议验证规则的元数据请求或文档
var ErrClientMetadataInvalid = newFault("client_metadata_invalid", KindInvalid, "invalid client metadata")

// ErrClientMetadataUnavailable 报告失败的元数据检索或刷新操作，可以稍后重试
var ErrClientMetadataUnavailable = newFault("client_metadata_unavailable", KindUnavailable, "client metadata temporarily unavailable")

// ErrConfigurationAddress 标记一个监听器设置，该设置无法拆分为主机和端口
var ErrConfigurationAddress = newFault("configuration_address", KindInternal, "server address requires host and port")

// ErrConfigurationConnections 标记无效的 PostgreSQL 或 Redis 连接设置
var ErrConfigurationConnections = newFault("configuration_connections", KindInternal, "invalid database or cache connection settings")

// ErrConfigurationDecode 封装一个无法解码为部署设置的配置文档
var ErrConfigurationDecode = newFault("configuration_decode", KindInternal, "configuration decode failed")

// ErrConfigurationDeliveryCIDR 标记无法作为网络解析的投递允许列表条目
var ErrConfigurationDeliveryCIDR = newFault("configuration_delivery_cidr", KindInternal, "invalid delivery cidr")

// ErrConfigurationDistinctOrigins 在 API 和账号来源规范化为相同值时进行标记
var ErrConfigurationDistinctOrigins = newFault("configuration_distinct_origins", KindInternal, "api and account origins must differ")

// ErrConfigurationDevelopmentOrigin 在开发模式下识别远程来源
var ErrConfigurationDevelopmentOrigin = newFault("configuration_development_origin", KindInternal, "development mode requires loopback origins")

// ErrConfigurationEncryption 标记一个设置，该设置不会解码为 32 字节的加密密钥
var ErrConfigurationEncryption = newFault("configuration_encryption", KindInternal, "invalid configuration encryption key")

// ErrConfigurationHTTPS 标记非 HTTPS 的源方案以及不允许多次回传的开发流程
var ErrConfigurationHTTPS = newFault("configuration_https", KindInternal, "configuration origin requires https")

// ErrConfigurationOrigin 标记一个无法作为简单应用来源使用的 URL
var ErrConfigurationOrigin = newFault("configuration_origin", KindInternal, "invalid configuration origin")

// ErrConfigurationOriginPort 标记明确的外部源端口，超出 TCP 端口范围
var ErrConfigurationOriginPort = newFault("configuration_origin_port", KindInternal, "invalid origin port")

// ErrConfigurationPasswordConcurrency 标记配置的工作协程密码数量超出允许范围
var ErrConfigurationPasswordConcurrency = newFault("configuration_password_concurrency", KindInternal, "password concurrency must be 1 to 16")

// ErrConfigurationPool 检查数据库连接限制，其打开和空闲的连接数超出范围
var ErrConfigurationPool = newFault("configuration_pool", KindInternal, "invalid database pool size")

// ErrConfigurationProxy 标记一个可信代理条目，该条目既不是 IP 地址也不是网络
var ErrConfigurationProxy = newFault("configuration_proxy", KindInternal, "invalid trusted proxy address")

// ErrConfigurationPublicSuffix 标记一个没有可注册域的依赖方主机名
var ErrConfigurationPublicSuffix = newFault("configuration_public_suffix", KindInternal, "relying party domain cannot be public suffix")

// ErrConfigurationRPDomain 标记一个应用主机在配置的依赖方域之外
var ErrConfigurationRPDomain = newFault("configuration_rp_domain", KindInternal, "configuration origin outside relying party domain")

// ErrConfigurationRPID 标记依赖方的设置存在缺失或无效的主机名语法
var ErrConfigurationRPID = newFault("configuration_rpid", KindInternal, "relying party identifier requires lowercase hostname")

// ErrConfigurationRead 在加载部署配置文件时引发失败
var ErrConfigurationRead = newFault("configuration_read", KindInternal, "configuration read failed")

// ErrConfigurationRegistrableDomain 标记一个没有可注册站点的非回环应用主机
var ErrConfigurationRegistrableDomain = newFault("configuration_registrable_domain", KindInternal, "origin requires registrable domain")

// ErrConfigurationSharedDomain 标记属于不同可注册站点的应用来源
var ErrConfigurationSharedDomain = newFault("configuration_shared_domain", KindInternal, "origins require shared registrable domain")

// ErrConfigurationSigningKey 标记一个没有活动签名密钥文件路径的部署
var ErrConfigurationSigningKey = newFault("configuration_signing_key", KindInternal, "signing key file required")

// ErrConnectorInvalid 标记那些导致提供方或存储字段验证失败的连接器设置
var ErrConnectorInvalid = newFault("connector_invalid", KindInvalid, "invalid connector configuration")

// ErrConnectorNotConfigured 报告能力或投递路线，但未配置可用的连接器
var ErrConnectorNotConfigured = newFault("connector_not_configured", KindConflict, "connector not configured")

// ErrConnectorNotFound 报告了一个标识符，但找不到对应的连接器记录
var ErrConnectorNotFound = newFault("connector_not_found", KindNotFound, "connector not found")

// ErrConnectorsUnavailable 报告连接器查找失败，无法访问或读取其支持存储
var ErrConnectorsUnavailable = newFault("connectors_unavailable", KindUnavailable, "connectors unavailable")

// ErrDatabaseInitialisation 在数据库连接准备就绪之前，捕获启动失败
var ErrDatabaseInitialisation = newFault("database_initialisation", KindInternal, "database initialisation failed")

// ErrLocalisationInitialisation 标记一个难以阅读的嵌入式翻译目录
var ErrLocalisationInitialisation = newFault("localisation_initialisation", KindInternal, "localisation initialisation failed")

// ErrDatabaseMigration 对准备、应用或释放锁定以进行模式更改的失败情况进行分类
var ErrDatabaseMigration = newFault("database_migration", KindInternal, "database migration failed")

// ErrDatabaseSchemaUpgradeRequired 在管理员命令之前识别待处理的迁移
var ErrDatabaseSchemaUpgradeRequired = newFault("database_schema_upgrade_required", KindInternal, "run migrate before using administrator commands")

// ErrDatabaseSchemaVersionUnknown 由不同后端版本更改的模式
var ErrDatabaseSchemaVersionUnknown = newFault("database_schema_version_unknown", KindInternal, "database schema version is unknown to this backend")

// ErrDeliveryAddress 标记被投递策略阻挡的明文或解析后的目标地址
var ErrDeliveryAddress = newFault("delivery_address", KindInternal, "delivery endpoint address not allowed")

// ErrDeliveryAttemptLimit 当排队的工作超出工作协程的尝试预算时，停止调度
var ErrDeliveryAttemptLimit = newFault("delivery_attempt_limit", KindInternal, "delivery attempt limit reached")

// ErrDeliveryResolution 报告称，投递主机名未能产生可用的 DNS 结果
var ErrDeliveryResolution = newFault("delivery_resolution", KindInternal, "delivery endpoint resolution failed")

// ErrDynamicClientConflict 在状态变更期间标记过时的动态客户端版本
var ErrDynamicClientConflict = newFault("dynamic_client_conflict", KindConflict, "dynamic client version changed")

// ErrDynamicClientUnavailable 标记一个动态客户端注册，该注册无法用于所请求的操作
var ErrDynamicClientUnavailable = newFault("dynamic_client_unavailable", KindInvalid, "dynamic client unavailable")

// ErrEncryptionKeyInvalid 标记关键材料，用于初始化应用的 32 字节密码密钥
var ErrEncryptionKeyInvalid = newFault("encryption_key_invalid", KindInternal, "invalid encryption key")

// ErrGeolocationFile 标记无法读取的文件状态信息，或超出支持类型和大小范围的地理定位文件
var ErrGeolocationFile = newFault("geolocation_file", KindInternal, "invalid geolocation database file")

// ErrGeolocationInvalid 封装一个地理定位文件，该文件的字节无法解析为 MaxMind 数据库格式
var ErrGeolocationInvalid = newFault("geolocation_invalid", KindInternal, "invalid geolocation database")

// ErrGeolocationOpen 处理无法打开配置好的地理定位文件的情况
var ErrGeolocationOpen = newFault("geolocation_open", KindInternal, "geolocation database open failed")

// ErrGeolocationRead 标记读取失败或过大的地理定位载荷
var ErrGeolocationRead = newFault("geolocation_read", KindInternal, "geolocation database read failed")

// ErrGeolocationSchema 标记数据库类型，不适用于支持的城市和国家格式
var ErrGeolocationSchema = newFault("geolocation_schema", KindInternal, "unsupported geolocation database schema")

// ErrGeolocationVerification 封装了一个未能通过完整性检查的地理定位数据库
var ErrGeolocationVerification = newFault("geolocation_verification", KindInternal, "geolocation database verification failed")

// ErrImageInvalid 标记无法在上传限制内解码和标准化头像
var ErrImageInvalid = newFault("image_invalid", KindInvalid, "invalid avatar image")

// ErrImpersonationClient 标记已失败或过期的应用凭据验证，以用于支持访问
var ErrImpersonationClient = newFault("impersonation_client", KindUnauthenticated, "invalid impersonation client")

// ErrInteractionAuthentication 在当前身份验证状态下，标记请求为不需要浏览器授权的请求
var ErrInteractionAuthentication = newFault("interaction_authentication", KindInvalid, "fresh authentication required")

// ErrInteractionConsumed 标记一个授权请求，该请求无法被当前浏览器流程修改
var ErrInteractionConsumed = newFault("interaction_consumed", KindInvalid, "interaction already used")

// ErrInteractionIncomplete 在请求未完成或绑定到原生代码时，防止浏览器代码被利用
var ErrInteractionIncomplete = newFault("interaction_incomplete", KindInvalid, "interaction incomplete")

// ErrLogoutSigningUnavailable 报告回传注销令牌的签名状态缺失
var ErrLogoutSigningUnavailable = newFault("logout_signing_unavailable", KindInternal, "logout signing unavailable")

// ErrLogoutURLInvalid 标记一个已注册的注销回退地址，但该地址没有可用的来源
var ErrLogoutURLInvalid = newFault("logout_url_invalid", KindInvalid, "invalid registered logout url")

// ErrLogoutURLLength 标记注销的继续，超过最大接受的字节长度
var ErrLogoutURLLength = newFault("logout_url_length", KindInvalid, "logout return url too long")

// ErrMailAddressInvalid 标记包含换行符的 SMTP 信封地址
var ErrMailAddressInvalid = newFault("mail_address_invalid", KindInternal, "invalid mail address")

// ErrMailJobInvalid 标记无法解码、打开或路由到记录发送方的排队电子邮件载荷
var ErrMailJobInvalid = newFault("mail_job_invalid", KindInternal, "invalid mail job")

// ErrMailNotConfigured 标识缺失或无法使用的电子邮件投递连接器
var ErrMailNotConfigured = newFault("mail_not_configured", KindInternal, "email delivery connector unavailable")

// ErrMailSenderInvalid 标记一个配置的 SMTP 发件人地址，该地址无法解析
var ErrMailSenderInvalid = newFault("mail_sender_invalid", KindInternal, "invalid mail sender")

// ErrMailTLSRequired 标记需要加密连接的 SMTP 投递或登录交换
var ErrMailTLSRequired = newFault("mail_tls_required", KindInternal, "smtp requires tls")

// ErrMailDelivery 标识失败的 SMTP 交换
var ErrMailDelivery = newFault("mail_delivery", KindInternal, "email delivery failed")

// ErrMediaDirectoryCreate 处理创建本地媒体存储目录失败的情况
var ErrMediaDirectoryCreate = newFault("media_directory_create", KindInternal, "media directory creation failed")

// ErrMediaDirectoryOpen 将打开媒体目录失败的情况伪装成有界文件系统根节点
var ErrMediaDirectoryOpen = newFault("media_directory_open", KindInternal, "media directory open failed")

// ErrMediaDirectoryRequired 标记一个未配置目录的本地媒体存储
var ErrMediaDirectoryRequired = newFault("media_directory_required", KindInternal, "media directory required")

// ErrPasswordByteLength 将密码哈希化后的长度限制标记出来
var ErrPasswordByteLength = newFault("password_byte_length", KindInvalid, "password must contain 12 to 128 bytes")

// ErrPasswordConcurrencyInvalid 在初始化密码哈希时，标记不支持的工作协程数量
var ErrPasswordConcurrencyInvalid = newFault("password_concurrency_invalid", KindInternal, "invalid password concurrency")

// ErrRecordNotFound 区分缺失的行或缓存条目与失败的查找
var ErrRecordNotFound = newFault("record_not_found", KindNotFound, "record not found")

// ErrSMSEndpointInvalid 验证一个配置好的短信 Webhook 地址，该地址无法生成 HTTP 请求
var ErrSMSEndpointInvalid = newFault("sms_endpoint_invalid", KindInternal, "invalid sms endpoint")

// ErrSMSJobInvalid 标记一个排队中的短信载荷，其密封信封无法解码或打开
var ErrSMSJobInvalid = newFault("sms_job_invalid", KindInternal, "invalid sms job")

// ErrSMSMessageInvalid 标记包含无效接收方或标识符数据或不可使用主体的 Webhook 短信请求
var ErrSMSMessageInvalid = newFault("sms_message_invalid", KindInternal, "invalid sms message")

// ErrSMSNotRetryable 指示队列停止自动重试，并保留该作业以供审查
var ErrSMSNotRetryable = newFault("sms_not_retryable", KindInternal, "sms delivery status requires review")

// ErrSMSPurposeUnsupported 用未支持的短信模板类别标记消息目的
var ErrSMSPurposeUnsupported = newFault("sms_purpose_unsupported", KindInternal, "unsupported sms purpose")

// ErrSMSRejected 从 SMS Webhook 返回了非成功的 HTTP 响应
var ErrSMSRejected = newFault("sms_rejected", KindInternal, "sms delivery rejected")

// ErrSMSTransport 处理发送短信 Webhook 请求时的失败情况
var ErrSMSTransport = newFault("sms_transport", KindInternal, "sms transport failed")

// ErrSealedValueInvalid 标记一个存储的秘密，其载荷无法解码或验证
var ErrSealedValueInvalid = newFault("sealed_value_invalid", KindInternal, "invalid sealed value")

// ErrSealedValueUnsupported 标记没有支持“密封值”前缀的信封
var ErrSealedValueUnsupported = newFault("sealed_value_unsupported", KindInternal, "unsupported sealed value")

// ErrSecurityNotInitialised 报告称，在使用安全原语之前，操作需要应用密钥
var ErrSecurityNotInitialised = newFault("security_not_initialised", KindInternal, "security not initialised")

// ErrSecurityNoticeInvalid 标记一个排队中的电子邮件安全通知，如果数据格式不正确或投递详情缺失
var ErrSecurityNoticeInvalid = newFault("security_notice_invalid", KindInternal, "invalid security notice")

// ErrSigningKeyPEM 标记一个活跃的签名密钥文件，但其中没有可读的 PEM 块
var ErrSigningKeyPEM = newFault("signing_key_pem", KindInternal, "signing key requires pem")

// ErrSigningKeyRSA 使用不支持的类型或 RSA 参数对签名密钥进行标记
var ErrSigningKeyRSA = newFault("signing_key_rsa", KindInternal, "unsupported rsa signing key parameters")

// ErrSigningKeyUnavailable 报告密钥查找或重新加载的 OIDC 签名状态不可用
var ErrSigningKeyUnavailable = newFault("signing_key_unavailable", KindInternal, "signing key unavailable")

// ErrUIDInvalid 在插入之前，验证提供的公共账号标识符是否通过验证
var ErrUIDInvalid = newFault("uid_invalid", KindInvalid, "invalid uid")

// ErrVerificationKeyLimit 标记一个关键负载，该负载将超过公钥集合的限制
var ErrVerificationKeyLimit = newFault("verification_key_limit", KindInternal, "verification key limit reached")

// ErrVerificationKeyPEM 标记一个没有 PEM 公钥块的验证文件
var ErrVerificationKeyPEM = newFault("verification_key_pem", KindInternal, "verification key requires public key pem")

// ErrVerificationKeyPattern 标记一个格式错误的验证文件 glob 或没有匹配文件的模式
var ErrVerificationKeyPattern = newFault("verification_key_pattern", KindInternal, "invalid verification key file pattern")

// ErrVerificationKeyRSA 使用不支持的类型或 RSA 参数标记验证密钥
var ErrVerificationKeyRSA = newFault("verification_key_rsa", KindInternal, "unsupported rsa verification key parameters")

// ErrVerificationKeySize 标记一个验证密钥文件的大小超过了允许的读取大小
var ErrVerificationKeySize = newFault("verification_key_size", KindInternal, "verification key file too large")

// ErrWebhookEndpointInvalid 标记一个已配置的事件目的地，该目的地无法用于 HTTP 请求
var ErrWebhookEndpointInvalid = newFault("webhook_endpoint_invalid", KindInternal, "invalid webhook endpoint")

// ErrWebhookRejected 从事件 Webhook 返回了非成功的 HTTP 响应
var ErrWebhookRejected = newFault("webhook_rejected", KindInternal, "webhook rejected")

// ErrWebhookTransport 封装了一个失败操作，同时发送了一个事件 Webhook 请求
var ErrWebhookTransport = newFault("webhook_transport", KindInternal, "webhook transport failed")

// ErrWebhookUnavailable 标记一个已排队事件，该事件的选定 Webhook 连接器缺失、禁用或类型不同
var ErrWebhookUnavailable = newFault("webhook_unavailable", KindInternal, "webhook connector unavailable")

// ErrDatabaseNotInitialised 标识一个无法使用的数据库句柄
var ErrDatabaseNotInitialised = newFault("database_not_initialised", KindInternal, "database not initialised")

// ErrRequestRateLimitInvalid 标识无效的请求限流配置
var ErrRequestRateLimitInvalid = newFault("request_rate_limit_invalid", KindInternal, "request rate limit invalid")
