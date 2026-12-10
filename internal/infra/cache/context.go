package cache

import (
	"context"

	"github.com/redis/go-redis/v9"
	"go.gh.ink/cask"
)

// Store 包含应用程序实例的 Redis 操作和命名空间
type Store struct {
	// Redis 执行事务性和速率限制操作
	Redis *redis.Client
	// Namespace 通过应用缓存管理临时值
	Namespace *cask.Namespace
}

// storeKey 为当前操作选定的缓存
type storeKey struct{}

// ConfiguredStore 返回启动时初始化的进程缓存
func ConfiguredStore() Store {
	return Store{Redis: R, Namespace: C}
}

// WithStore 为包含的请求或工作协程提供缓存
func WithStore(ctx context.Context, store Store) context.Context {
	return context.WithValue(ctx, storeKey{}, store)
}

// ForContext 返回操作缓存或配置的处理缓存
func ForContext(ctx context.Context) Store {
	if store, ok := ctx.Value(storeKey{}).(Store); ok {
		return store
	}
	return ConfiguredStore()
}
