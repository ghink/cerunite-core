package apperrors

// PasswordLengthError 携带策略的字符最小和字节最大限制
type PasswordLengthError struct {
	// MinimumCharacters 确定配置的最小字符数
	MinimumCharacters int
	// MaximumBytes 标识密码存储可接受的最大大小
	MaximumBytes int
}

// Error 返回稳定的密码策略信息
func (e *PasswordLengthError) Error() string { return ErrPasswordLength.Error() }

// Unwrap 保留密码长度分类
func (e *PasswordLengthError) Unwrap() error { return ErrPasswordLength }
