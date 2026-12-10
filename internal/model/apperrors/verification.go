package apperrors

// ErrSecondFactorLocked 标识一个临时性的账号级二次验证锁定
var ErrSecondFactorLocked = newFault("second_factor_locked", KindRateLimited, "second factor temporarily locked")

// ErrReauthenticationLocked 标识临时密码、重新认证锁定
var ErrReauthenticationLocked = newFault("reauthentication_locked", KindRateLimited, "password reauthentication temporarily locked")
