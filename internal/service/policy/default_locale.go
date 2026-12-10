package policy

import (
	"context"
	"sync/atomic"
	"time"
)

// defaultLocaleLifetime 限制进程服务记忆中的默认语言的时间长度
const defaultLocaleLifetime = 10 * time.Second

// defaultLocaleTimeout 限制一次记住的默认语言的刷新次数
const defaultLocaleTimeout = time.Second

// defaultLocaleEntry 存储一个已记住的默认语言及其有效期
type defaultLocaleEntry struct {
	locale  string
	expires time.Time
}

// defaultLocaleCache 保留最近加载的默认语言
var defaultLocaleCache atomic.Pointer[defaultLocaleEntry]

// defaultLocaleRefreshing 标记正在刷新，因此并发请求会保留记忆中的值
var defaultLocaleRefreshing atomic.Bool

// DefaultLocale 在每次请求时，返回默认语言实例，无需查询存储
func DefaultLocale(ctx context.Context) string {
	entry := defaultLocaleCache.Load()

	if entry != nil && time.Now().Before(entry.expires) {
		return entry.locale
	}

	if !defaultLocaleRefreshing.CompareAndSwap(false, true) {
		return rememberedLocale(entry)
	}

	defer defaultLocaleRefreshing.Store(false)

	// 在短时限内加载当前设置，并在发生失败时保留记忆的值
	bounded, cancel := context.WithTimeout(ctx, defaultLocaleTimeout)
	defer cancel()
	settings, err := Get(bounded)

	if err != nil {
		return rememberedLocale(entry)
	}

	defaultLocaleCache.Store(&defaultLocaleEntry{settings.DefaultLocale, time.Now().Add(defaultLocaleLifetime)})
	return settings.DefaultLocale
}

// rememberedLocale 返回最后一次加载的默认语言，或者在第一次加载之前返回空值
func rememberedLocale(entry *defaultLocaleEntry) string {
	if entry == nil {
		return ""
	}

	return entry.locale
}

// ForgetDefaultLocale 在设置更改后丢弃记忆中的默认语言
func ForgetDefaultLocale() {
	defaultLocaleCache.Store(nil)
}
