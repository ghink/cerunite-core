package auth

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"go.gh.ink/toolbox/data"
	"go.gh.ink/toolbox/xfmt"
)

// TestContactCooldownDoesNotSpendSharedQuota 仅为已接受的投递尝试保留调用者容量
func TestContactCooldownDoesNotSpendSharedQuota(t *testing.T) {
	client := newCodeRedisFixture(t)
	ctx := context.Background()
	rules := []codeRateRule{{"fixture-caller", "shared-address", 2, time.Minute}}

	if err := limitCodeDelivery(ctx, "first@example.test", rules); err != nil {
		t.Fatal(err)
	}

	for range 12 {
		err := limitCodeDelivery(ctx, "first@example.test", rules)
		var retry *apperrors.RetryError

		if !errors.Is(err, apperrors.ErrAuthenticationRateLimited) || !errors.As(err, &retry) || retry.After <= 0 || retry.After > time.Minute {
			t.Fatal("destination quota lost its retry delay", err)
		}
	}

	if err := limitCodeDelivery(ctx, "second@example.test", rules); err != nil {
		t.Fatal("rejected resends spent another recipient's allowance", err)
	}

	if err := limitCodeDelivery(ctx, "third@example.test", rules); !errors.Is(err, apperrors.ErrAuthenticationRateLimited) {
		t.Fatal("shared caller quota was bypassed", err)
	}

	exists, err := client.Exists(ctx, testutil.Must(cache.Key("limit:code-daily", security.Digest("third@example.test")))).Result()

	if err != nil || exists != 0 {
		t.Fatal("rejected delivery spent a destination allowance", exists, err)
	}
}

// TestConcurrentCodeDeliveriesRespectSharedQuota 在独立寻址的请求之间强制执行一个共享的能力
func TestConcurrentCodeDeliveriesRespectSharedQuota(t *testing.T) {
	newCodeRedisFixture(t)
	rules := []codeRateRule{{"fixture-caller", "shared-address", 5, time.Minute}}
	var workers sync.WaitGroup
	var accepted atomic.Int32
	failures := make(chan error, 30)

	for index := range 30 {
		workers.Go(func() {
			err := limitCodeDelivery(context.Background(), xfmt.Sprintf("recipient%d@example.test", index), rules)

			if err == nil {
				accepted.Add(1)
			} else if !errors.Is(err, apperrors.ErrAuthenticationRateLimited) {
				failures <- err
			}
		})
	}

	workers.Wait()
	close(failures)

	for err := range failures {
		t.Fatal(err)
	}

	if accepted.Load() != 5 {
		t.Fatal("simultaneous deliveries exceeded shared capacity", accepted.Load())
	}
}

// TestCodeQuotaReportsLongestWait 在较短的重新发送冷却时间适用时，保持每日配额可见
func TestCodeQuotaReportsLongestWait(t *testing.T) {
	client := newCodeRedisFixture(t)
	ctx := context.Background()
	identifier := "recipient@example.test"

	for _, fixture := range []struct {
		kind  string
		count int
		ttl   time.Duration
	}{
		{"code-destination", 1, 20 * time.Second}, {"code-daily", 20, 2 * time.Hour},
	} {
		if err := client.Set(
			ctx,
			testutil.Must(cache.Key(data.StrConcat("limit:", fixture.kind), security.Digest(identifier))),
			fixture.count,
			fixture.ttl,
		).Err(); err != nil {
			t.Fatal(err)
		}
	}

	err := limitCodeDelivery(ctx, identifier, []codeRateRule{{"fixture-caller", "address", 12, time.Hour}})
	var retry *apperrors.RetryError

	if !errors.Is(err, apperrors.ErrAuthenticationRateLimited) || !errors.As(err, &retry) || retry.After < 119*time.Minute || retry.After > 2*time.Hour {
		t.Fatal("longer daily quota was hidden behind the resend interval", err)
	}
}
