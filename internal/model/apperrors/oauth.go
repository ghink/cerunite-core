package apperrors

// ErrOAuthInvalidRequest 标识一个格式错误的 OAuth 协议请求
var ErrOAuthInvalidRequest = newFault("oauth_invalid_request", KindInvalid, "oauth request invalid")

// ErrOAuthRequestURIUnsupported 标识了一个不受支持的引用授权请求
var ErrOAuthRequestURIUnsupported = newFault("oauth_request_uri_unsupported", KindInvalid, "referenced authorisation requests unsupported")

// ErrOAuthMethodNotAllowed 使用不支持的方法发送 OAuth 协议请求
var ErrOAuthMethodNotAllowed = newFault("oauth_method_not_allowed", KindMethodNotAllowed, "oauth request method not allowed")

// ErrOAuthInvalidClient 标识 OAuth 客户端认证是否失败
var ErrOAuthInvalidClient = newFault("oauth_invalid_client", KindUnauthenticated, "oauth client authentication failed")

// ErrOAuthClientRejected 标识一个对于该请求来说未知或不被接受的 OAuth 客户端
var ErrOAuthClientRejected = newFault("oauth_client_rejected", KindInvalid, "oauth client not accepted")

// ErrOAuthUnauthorisedClient 标识一个可能不使用请求的授权的 OAuth 客户端
var ErrOAuthUnauthorisedClient = newFault("oauth_unauthorised_client", KindInvalid, "oauth client not authorised for this grant")

// ErrOAuthUnsupportedGrantType 该端点不支持某种 OAuth 授权类型
var ErrOAuthUnsupportedGrantType = newFault("oauth_unsupported_grant_type", KindInvalid, "oauth grant type unsupported")

// ErrOAuthInvalidGrant 标识一个无效、过期、被撤销或已被使用的 OAuth 授权
var ErrOAuthInvalidGrant = newFault("oauth_invalid_grant", KindInvalid, "oauth grant invalid")

// ErrOAuthInvalidScope 标识一个未知或超出允许范围的 OAuth 作用域
var ErrOAuthInvalidScope = newFault("oauth_invalid_scope", KindInvalid, "oauth scope invalid")

// ErrOAuthAccessDenied 标识资源所有者或策略是否拒绝了某个 OAuth 授权
var ErrOAuthAccessDenied = newFault("oauth_access_denied", KindInvalid, "oauth authorisation denied")

// ErrOAuthExpiredToken 标识过期的 OAuth 设备码
var ErrOAuthExpiredToken = newFault("oauth_expired_token", KindInvalid, "oauth device code expired")

// ErrOAuthAuthorisationPending 标识用户尚未完成的 OAuth 设备授权
var ErrOAuthAuthorisationPending = newFault("oauth_authorisation_pending", KindInvalid, "oauth authorisation pending")

// ErrOAuthSlowDown 标识一个过于频繁轮询的 OAuth 设备客户端
var ErrOAuthSlowDown = newFault("oauth_slow_down", KindInvalid, "oauth polling too frequent")

// ErrOAuthTemporarilyUnavailable 标识一个 OAuth 端点，要求客户端稍后重试
var ErrOAuthTemporarilyUnavailable = newFault("oauth_temporarily_unavailable", KindRateLimited, "oauth endpoint temporarily unavailable")

// ErrOAuthServiceUnavailable 标识一个 OAuth 端点，该端点的依赖项暂时不可用
var ErrOAuthServiceUnavailable = newFault("oauth_service_unavailable", KindUnavailable, "oauth service unavailable")
