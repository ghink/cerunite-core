package apperrors

// ErrLinkRequestQueue 标识无法使用的持久化电子邮件链接请求存储
var ErrLinkRequestQueue = newFault("link_request_queue", KindUnavailable, "email link request queue unavailable")

// ErrLinkRequestInvalid 标识一个无法读取或无效的存储电子邮件链接请求
var ErrLinkRequestInvalid = newFault("link_request_invalid", KindInternal, "stored email link request invalid")
