package cache

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/testutil/testenv"

	"github.com/redis/go-redis/v9"
	"go.gh.ink/cask"
	"go.gh.ink/toolbox/data"
)

// TestRedisAtomicChallengesAndRateLimits 验证 Redis 原子质询和限流机制
func TestRedisAtomicChallengesAndRateLimits(t *testing.T) {
	address := os.Getenv("CERUNITE_TEST_REDIS")
	if address == "" {
		testenv.Unavailable(t, "set CERUNITE_TEST_REDIS for Redis integration tests")
	}
	if err := security.Init(base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901")), 1); err != nil {
		t.Fatal(err)
	}
	R = redis.NewClient(&redis.Options{Addr: address})
	t.Cleanup(func() { R.Close(); R, C = nil, nil })
	var err error
	C, err = cask.New(R, "cerunite")

	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := R.Ping(ctx).Err(); err != nil {
		t.Fatal(err)
	}
	id := data.StrConcat("private@example.com/", security.Token())
	key, err := Key("challenge", id)
	if err != nil || strings.Contains(key, "private") {
		t.Fatal("identifier leaked in Redis key")
	}
	if err := Put(ctx, "challenge", id, map[string]string{"code": "123456"}, time.Minute); err != nil {
		t.Fatal(err)
	}

	namespace, err := entry(ctx, "challenge", id)
	if err != nil || namespace.Key() != key {
		t.Fatal("cache namespace changed the protected key")
	}
	var saved map[string]string
	if err := Get(ctx, "challenge", id, &saved); err != nil || saved["code"] != "123456" {
		t.Fatal("cask JSON round trip failed", err)
	}
	if ttl, err := R.PTTL(ctx, key).Result(); err != nil || ttl <= 0 || ttl > time.Minute {
		t.Fatal("cask cache entry lost TTL", ttl, err)
	}
	if err := Put(ctx, "challenge", id, saved, 0); err == nil {
		t.Fatal("accepted non-expiring challenge")
	}

	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			var value map[string]string
			err := Take(ctx, "challenge", id, &value)
			if err == nil {
				if value["code"] != "123456" {
					t.Error("challenge changed")
				}
				wins.Add(1)
			} else if !errors.Is(err, redis.Nil) {
				t.Error(err)
			}
		})
	}
	wg.Wait()

	if wins.Load() != 1 {
		t.Fatalf("single-use challenge accepted %d times", wins.Load())
	}
	var allowed atomic.Int32
	for range 100 {
		wg.Go(func() {
			if ok, err := Allow(ctx, "test", id, 10, time.Minute); err != nil {
				t.Error(err)
			} else if ok {
				allowed.Add(1)
			}
		})
	}
	wg.Wait()

	if allowed.Load() != 10 {
		t.Fatalf("rate limit allowed %d requests instead of 10", allowed.Load())
	}
	// 在忽略请求延迟的情况下强制设置到期时间，需先检查配置好的窗口
	key, err = Key("limit:test", id)
	if err != nil {
		t.Fatal(err)
	}
	if ttl, err := R.PTTL(ctx, key).Result(); err != nil || ttl <= 0 || ttl > time.Minute {
		t.Fatal("rate limiter TTL missing or invalid", ttl, err)
	}
	if err := R.PExpire(ctx, key, time.Millisecond).Err(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)

	for {
		n, err := R.Exists(ctx, key).Result()
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("rate limit key did not expire")
		}
		time.Sleep(10 * time.Millisecond)
	}

	if ok, err := Allow(ctx, "test", id, 10, time.Second); err != nil || !ok {
		t.Fatal("rate limit did not expire")
	}
	if err := R.Del(ctx, key).Err(); err != nil {
		t.Fatal(err)
	}
	R.Close()
	if ok, err := Allow(ctx, "test", id, 10, time.Second); ok || !errors.Is(err, apperrors.ErrCacheUnavailable) {
		t.Fatal("rate limiter failed open")
	}
}

// TestChallengeFailureDistinguishesMisses 验证过期的质询与缓存中断是区分开来的
func TestChallengeFailureDistinguishesMisses(t *testing.T) {
	for _, test := range []struct {
		cause error
		fault *apperrors.Fault
	}{{redis.Nil, apperrors.ErrRecordNotFound}, {context.DeadlineExceeded, apperrors.ErrCacheUnavailable}} {
		err := challengeFailure(test.cause, "cache.consume")
		if !errors.Is(err, test.cause) || !errors.Is(err, test.fault) {
			t.Fatal("challenge failure lost its cause or classification", err)
		}
	}
}
