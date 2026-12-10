package apperrors

import "time"

// RetryError 在调用者可以重试之前，保留一个有限延迟的失败状态
type RetryError struct {
	// After 指定在再次尝试之前的剩余等待时间
	After time.Duration
	cause error
}

// Error 返回原始的稳定应用消息
func (failure *RetryError) Error() string { return failure.cause.Error() }

// Unwrap 保留原有的应用分类和依赖原因
func (failure *RetryError) Unwrap() error { return failure.cause }

// WithRetryAfter 增加一个正值的重试延迟，该延迟不超过配置的最大锁定时长
func WithRetryAfter(err error, delay time.Duration) error {
	if err == nil || delay <= 0 {
		return err
	}

	return &RetryError{After: min(max(delay, time.Second), 24*time.Hour), cause: err}
}

// ErrVerifiedAccountMissing 标识一个已确认的联系人，且该联系人没有账号
var ErrVerifiedAccountMissing = newFault("verified_account_missing", KindNotFound, "verified contact has no account")

// ErrVerifiedAccountDisabled 标识一个需要管理员协助的已验证账号
var ErrVerifiedAccountDisabled = newFault("verified_account_disabled", KindForbidden, "verified account disabled")
