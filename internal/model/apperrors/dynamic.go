package apperrors

// ErrDynamicClientRetained 表示因发现信息或授权状态需要保留的动态应用
var ErrDynamicClientRetained = newFault("dynamic_client_retained", KindConflict, "dynamic application still retained")
