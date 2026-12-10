package policy_test

import (
	"context"
	"database/sql/driver"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"go.gh.ink/toolbox/data"
)

// localeSettingsEngine 提供存储的默认语言，并统计读取该语言的查询数量
func localeSettingsEngine(t *testing.T, locale *atomic.Value, fail *atomic.Bool, delay time.Duration) *atomic.Int64 {
	t.Helper()
	queries := new(atomic.Int64)
	engine := testutil.SQLEngine(t, testutil.SQLFixture{Query: func(ctx context.Context, _ string, _ []driver.NamedValue) (driver.Rows, error) {
		queries.Add(1)

		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}

		if fail.Load() {
			return nil, apperrors.ErrPolicyUnavailable
		}

		value := data.StrConcat(`{"default_locale":"`, locale.Load().(string), `"}`)
		return testutil.SQLRows([]string{"value"}, []driver.Value{value}), nil
	}})
	previous := database.E
	database.E = engine
	policy.ForgetDefaultLocale()
	t.Cleanup(func() {
		database.E = previous
		policy.ForgetDefaultLocale()
	})
	return queries
}

// TestDefaultLocaleIsRememberedBetweenRequests 验证一次存储读取是否同时满足多个请求，直到设置发生变化
func TestDefaultLocaleIsRememberedBetweenRequests(t *testing.T) {
	locale, fail := new(atomic.Value), new(atomic.Bool)
	locale.Store("en")
	queries := localeSettingsEngine(t, locale, fail, 0)

	for range 50 {
		if got := policy.DefaultLocale(context.Background()); got != "en" {
			t.Fatalf("default language %q, want en", got)
		}
	}

	if queries.Load() != 1 {
		t.Fatalf("default language was read %d times", queries.Load())
	}

	// A committed settings change 会丢弃已记住的值
	locale.Store("zh-CN")
	policy.ForgetDefaultLocale()

	if got := policy.DefaultLocale(context.Background()); got != "zh-CN" || queries.Load() != 2 {
		t.Fatalf("changed default language %q after %d reads", got, queries.Load())
	}
}

// TestDefaultLocaleSurvivesStorageFailure 在存储不可用时，验证是否保留了过期的数值
func TestDefaultLocaleSurvivesStorageFailure(t *testing.T) {
	locale, fail := new(atomic.Value), new(atomic.Bool)
	locale.Store("en")
	queries := localeSettingsEngine(t, locale, fail, 0)

	if got := policy.DefaultLocale(context.Background()); got != "en" {
		t.Fatalf("default language %q, want en", got)
	}

	// 使记忆中的值失效，并导致下一次读取失败
	policy.ExpireDefaultLocale("en")
	fail.Store(true)

	if got := policy.DefaultLocale(context.Background()); got != "en" || queries.Load() != 2 {
		t.Fatalf("failed refresh returned %q after %d reads", got, queries.Load())
	}

	policy.ForgetDefaultLocale()

	if got := policy.DefaultLocale(context.Background()); got != "" {
		t.Fatalf("unavailable storage produced default language %q", got)
	}
}

// TestDefaultLocaleRefreshDoesNotBlockRequests 验证只有有限数量的读取器才能遇到缓慢的存储延迟
func TestDefaultLocaleRefreshDoesNotBlockRequests(t *testing.T) {
	locale, fail := new(atomic.Value), new(atomic.Bool)
	locale.Store("en")
	queries := localeSettingsEngine(t, locale, fail, 10*time.Second)
	policy.ExpireDefaultLocale("zh-CN")
	started := time.Now()
	var group sync.WaitGroup

	for range 20 {
		group.Go(func() {

			if got := policy.DefaultLocale(context.Background()); got != "zh-CN" {
				t.Errorf("default language during slow refresh %q", got)
			}
		})
	}

	group.Wait()

	if elapsed := time.Since(started); elapsed > 3*policy.DefaultLocaleTimeout {
		t.Fatalf("slow storage delayed requests for %s", elapsed)
	}

	if queries.Load() != 1 {
		t.Fatalf("slow refresh issued %d concurrent reads", queries.Load())
	}
}
