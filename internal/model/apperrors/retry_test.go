package apperrors

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestRetryDelayPreservesCauses 在有限的时间内保留包装后的哨兵错误和原始失败情况
func TestRetryDelayPreservesCauses(t *testing.T) {
	cause := WithCause(ErrAuthenticationRateLimited, context.DeadlineExceeded)
	err := WithContext(WithRetryAfter(cause, 1500*time.Millisecond), "authentication.code.quota")
	var retry *RetryError
	status, _, known := classify(err)

	if !errors.Is(
		err,
		ErrAuthenticationRateLimited,
	) || !errors.Is(err, context.DeadlineExceeded) || !errors.As(err, &retry) || retry.After != 1500*time.Millisecond || !known || status != KindRateLimited {
		t.Fatal("retry metadata discarded its original classification or causes")
	}

	if WithRetryAfter(nil, time.Minute) != nil || WithRetryAfter(cause, 0) != cause {
		t.Fatal("empty retry metadata changed its original outcome")
	}

	for _, delay := range []time.Duration{time.Nanosecond, 48 * time.Hour} {
		var bounded *RetryError

		if !errors.As(WithRetryAfter(cause, delay), &bounded) || bounded.After < time.Second || bounded.After > 24*time.Hour {
			t.Fatal("retry duration escaped its bounds")
		}
	}
}
