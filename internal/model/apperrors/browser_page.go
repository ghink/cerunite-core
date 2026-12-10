package apperrors

// ErrBrowserPageUnavailable 检测到无法渲染安全浏览器文档的失败
var ErrBrowserPageUnavailable = newFault("browser_page_unavailable", KindInternal, "browser page unavailable")

// ErrLogoutReceiptExpired 标识无效的、已消耗的或过期的浏览器注销记录
var ErrLogoutReceiptExpired = newFault("logout_receipt_expired", KindInvalid, "logout receipt expired")
