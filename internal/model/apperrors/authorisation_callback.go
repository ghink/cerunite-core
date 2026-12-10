package apperrors

// ErrAuthorisationCallbackInvalid 标识无效的或不匹配的浏览器回调权限
var ErrAuthorisationCallbackInvalid = newFault("authorisation_callback_invalid", KindInvalid, "invalid authorisation callback")
