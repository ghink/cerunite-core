package apperrors

// ErrPolicyUnavailable 报告未能加载用于策略检查的身份设置
var ErrPolicyUnavailable = newFault("policy_unavailable", KindUnavailable, "identity policy unavailable")

// ErrPolicyCacheUnavailable 在读取或更新登录锁定状态时报告缓存失败
var ErrPolicyCacheUnavailable = newFault("policy_cache_unavailable", KindUnavailable, "authentication cache unavailable")

// ErrEmailDomainBlocked 报告某个地址不在身份策略允许的域名范围内
var ErrEmailDomainBlocked = newFault("email_domain_blocked", KindInvalid, "email domain not permitted")

// ErrPasswordLength 对涉及字符编码或长度限制的密码策略失败进行分类
var ErrPasswordLength = newFault("password_length", KindInvalid, "password length requirements not met")

// ErrPasswordClasses 报告称密码使用的字符类数量少于策略要求的限制
var ErrPasswordClasses = newFault("password_classes", KindInvalid, "password character requirements not met")

// ErrPasswordRepeated 通过重复一个字符或片段来生成密码
var ErrPasswordRepeated = newFault("password_repeated", KindInvalid, "password contains repeated characters or segments")

// ErrPasswordBlockedWord 根据密码策略的单词列表进行不区分大小写的匹配识别
var ErrPasswordBlockedWord = newFault("password_blocked_word", KindInvalid, "password contains a blocked word")

// ErrPasswordUserInfo 报告称，某个提议的密码中包含账号持有人信息的片段
var ErrPasswordUserInfo = newFault("password_user_info", KindInvalid, "password contains account information")

// ErrPasswordBreachUnavailable 报告称，配置的违规查找功能未能完成
var ErrPasswordBreachUnavailable = newFault("password_breach_unavailable", KindUnavailable, "password breach check unavailable")

// ErrPasswordBreached 报告提议密码的摘要已知违规匹配情况
var ErrPasswordBreached = newFault("password_breached", KindInvalid, "password found in breach records")

// ErrProfileObject 对畸形、非对象或过大的账号资料载荷进行分类
var ErrProfileObject = newFault("profile_object", KindInvalid, "profile must be a json object within 8 kib")

// ErrProfileField 在允许的账号资料字段之外报告顶级密钥
var ErrProfileField = newFault("profile_field", KindInvalid, "unsupported profile field")

// ErrProfileAddress 报告称一个个人资料地址没有结构化字段映射
var ErrProfileAddress = newFault("profile_address", KindInvalid, "address must be a json object")

// ErrProfileAddressField 将未知地址键或值分类到其文本边界之外
var ErrProfileAddressField = newFault("profile_address_field", KindInvalid, "invalid address field")

// ErrProfileText 报告一个个人资料声明，其值未通过有界文本检查
var ErrProfileText = newFault("profile_text", KindInvalid, "profile text exceeds 1024 bytes or has an invalid type")

// ErrProfileURL 报告称，一个已填充的个人资料或网站链接未能通过公共 HTTPS 验证
var ErrProfileURL = newFault("profile_url", KindInvalid, "profile website requires https")

// ErrProfileBirthdate 声明一个已填充的出生日期无法被解析为日历日期
var ErrProfileBirthdate = newFault("profile_birthdate", KindInvalid, "invalid profile birthdate")

// ErrProfileTimezone 报告一个不在支持的地理位置数据库中的个人资料时区
var ErrProfileTimezone = newFault("profile_timezone", KindInvalid, "invalid profile time zone")

// ErrProfileLocale 报告称，无法将已填充的地域解析为语言标签
var ErrProfileLocale = newFault("profile_locale", KindInvalid, "invalid profile language tag")
