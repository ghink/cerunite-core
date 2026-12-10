package cache_test

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
)

// TestLimiterDistinguishesFailures 验证配额、基础设施故障和无效配置
func TestLimiterDistinguishesFailures(t *testing.T) {
	previous := cache.R
	t.Cleanup(func() { cache.R = previous })
	if err := security.Init(base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901")), 1); err != nil {
		t.Fatal(err)
	}
	cause := &net.OpError{Op: "dial", Net: "tcp", Err: context.DeadlineExceeded}
	for _, tc := range []struct {
		name    string
		count   int64
		cause   error
		allowed bool
	}{{"within quota", 1, nil, true}, {"quota exceeded", 11, nil, false}, {"timeout", 0, cause, false}} {
		t.Run(tc.name, func(t *testing.T) {
			cache.R = testutil.RateLimitRedis(t, tc.count, tc.cause)
			allowed, err := cache.Allow(context.Background(), "test", "private@example.com", 10, time.Minute)

			if allowed != tc.allowed || (err != nil) != (tc.cause != nil) {
				t.Fatal("limiter changed quota or failure classification", allowed, err)
			}
			if tc.cause != nil {
				var network *net.OpError
				if !errors.Is(err, apperrors.ErrCacheUnavailable) || !errors.Is(err, context.DeadlineExceeded) || !errors.As(err, &network) || network != cause {
					t.Fatal("limiter lost its stable classification or original cause", err)
				}
			}
		})
	}
	cache.R = nil
	if allowed, err := cache.Allow(context.Background(), "test", "id", 10, time.Minute); allowed || !errors.Is(err, apperrors.ErrCacheUnavailable) {
		t.Fatal("missing cache was not classified as a server failure", err)
	}
	cache.R = testutil.RateLimitRedis(t, 1, nil)
	if allowed, err := cache.Allow(context.Background(), "test", "id", 0, time.Minute); allowed || !errors.Is(err, apperrors.ErrRequestRateLimitInvalid) {
		t.Fatal("invalid limit was not classified as a configuration failure", err)
	}
}
