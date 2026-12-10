package apperrors

// ErrAccessForbidden 报告调用者没有执行该请求操作的权限
var ErrAccessForbidden = newFault("access_forbidden", KindForbidden, "access forbidden")

// ErrResourceNotFound 表示对资源的查找，调用者无法看到任何资源
var ErrResourceNotFound = newFault("resource_not_found", KindNotFound, "resource not found")

// ErrResourceConflict 报告称当前资源状态无法执行所请求的操作
var ErrResourceConflict = newFault("resource_conflict", KindConflict, "resource conflict")

// ErrSettingsChanged 标识一个过时的实例设置版本
var ErrSettingsChanged = newFault("settings_changed", KindConflict, "instance settings changed")

// ErrApplicationChanged 根据过时的应用配置报告保存情况
var ErrApplicationChanged = newFault("application_changed", KindConflict, "application settings changed")

// ErrInternal 在不暴露底层细节的情况下，对意外故障进行分类
var ErrInternal = newFault("internal", KindInternal, "internal server error")

// ErrHandlerPanic 标识恢复的请求处理失败
var ErrHandlerPanic = newFault("handler_panic", KindInternal, "request handler failed")

// ErrRequestTooLarge 报告称请求体超过了其大小限制
var ErrRequestTooLarge = newFault("request_too_large", KindTooLarge, "request too large")

// ErrServiceUnavailable 报告一个依赖项或截止日期的失败，导致无法完成操作
var ErrServiceUnavailable = newFault("service_unavailable", KindUnavailable, "service unavailable")

// ErrMediaTypeUnsupported 报告一条路由无法接受请求体内容类型
var ErrMediaTypeUnsupported = newFault("media_type_unsupported", KindUnsupportedMedia, "unsupported media type")
