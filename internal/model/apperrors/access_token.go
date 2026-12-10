package apperrors

// ErrOIDCAccessTokenInvalid 标识已缺失、过期或被撤销的 OIDC 持有者授权
var ErrOIDCAccessTokenInvalid = newFault("oidc_access_token_invalid", KindUnauthenticated, "access token invalid")
