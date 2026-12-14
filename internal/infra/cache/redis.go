// Package cache 在 Redis 中存储短时的身份验证状态和限流信息
package cache

import (
	"context"
	"errors"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"github.com/redis/go-redis/v9"
	"go.gh.ink/cask"
	_ "go.gh.ink/cask/redis"
	"go.gh.ink/json"
	"go.gh.ink/timex"
	"go.gh.ink/toolbox/data"
)

// R 持有共享的 Redis 连接
var R *redis.Client

// C 持有应用缓存命名空间
var C *cask.Namespace

// Init 打开并检查配置的 Redis 缓存
func Init() error {
	if !security.Ready() {
		return apperrors.WithContext(apperrors.ErrSecurityNotInitialised, "cache.init")
	}
	client, err := Connect(context.Background(), config.Get().Redis)
	if err != nil {
		return err
	}
	ns, err := cask.New(client, "cerunite")
	if err != nil {
		_ = client.Close()
		return err
	}
	R, C = client, ns
	return nil
}

// Connect 打开一个独立的缓存连接并检查其可用性
func Connect(ctx context.Context, cfg config.RedisConfig) (*redis.Client, error) {
	client := redis.NewClient(&redis.Options{
		Addr: cfg.Address, Password: cfg.Password, DB: cfg.DB, PoolSize: 8, MinIdleConns: 1,
		DialTimeout: 5 * time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second,
	})

	// 在发布 Redis 客户端之前检查连接性
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := client.Ping(ctx).Err(); err != nil {
		_ = client.Close()
		return nil, err
	}
	return client, nil
}

// Cleanup 关闭缓存连接
func Cleanup() {
	if R != nil {
		_ = R.Close()
	}
	R, C = nil, nil
}

// Key 使用命名空间生成缓存键，并隐藏其私有标识符
func Key(kind, id string) (string, error) {
	hash, err := security.MAC(strings.Join([]string{kind, id}, "\x00"))
	if err != nil {
		return "", err
	}
	return data.StrConcat("cerunite:", kind, ":", hash), nil
}

// entry 返回相同哈希标识符的生态系统缓存条目
func entry(ctx context.Context, kind, id string) (*cask.Namespace, error) {
	hash, err := security.MAC(strings.Join([]string{kind, id}, "\x00"))
	if err != nil {
		return nil, err
	}
	return ForContext(ctx).Namespace.Namespace(kind, hash), nil
}

// Put 存储一个包含过期时间的 JSON 值
func Put(ctx context.Context, kind, id string, value any, ttl time.Duration) error {
	store := ForContext(ctx)
	if store.Redis == nil || store.Namespace == nil {
		return apperrors.ErrCacheUnavailable
	}
	if ttl <= 0 {
		return apperrors.ErrCacheTTLInvalid
	}
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	ns, err := entry(ctx, kind, id)
	if err != nil {
		return err
	}
	return ns.Set(ctx, data, timex.FromStdDuration(ttl))
}

// Get 加载并解码缓存的 JSON 值
func Get(ctx context.Context, kind, id string, dst any) error {
	_, err := GetSnapshot(ctx, kind, id, dst)
	return err
}

// GetSnapshot 解码缓存并保留原始字节，供后续原子比较使用
func GetSnapshot(ctx context.Context, kind, id string, dst any) (string, error) {
	store := ForContext(ctx)
	if store.Redis == nil || store.Namespace == nil {
		return "", apperrors.ErrCacheUnavailable
	}
	ns, err := entry(ctx, kind, id)
	if err != nil {
		return "", err
	}
	raw, err := ns.Get(ctx)
	if err != nil {
		return "", challengeFailure(err, "cache.read")
	}
	if err = model.DecodeStoredJSON(raw, dst); err != nil {
		return "", err
	}
	return string(raw), nil
}

var takeScript = redis.NewScript(`
local value = redis.call('GET', KEYS[1])
if value then redis.call('DEL', KEYS[1]) end
return value
`)

// removeMatchingScript 仅在存储的字节匹配时删除缓存值
var removeMatchingScript = redis.NewScript(`
if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('DEL', KEYS[1]) end
return 0
`)

// RemoveIfEqual 原子性地删除未更改的 JSON 值，并报告是否匹配
func RemoveIfEqual(ctx context.Context, kind, id string, snapshot string) (bool, error) {
	client := ForContext(ctx).Redis
	if client == nil {
		return false, apperrors.ErrCacheUnavailable
	}
	key, err := Key(kind, id)
	if err != nil {
		return false, err
	}

	// 旧记录的字段拼写可能不同，重新编码会让同一条记录比较失败
	removed, err := removeMatchingScript.Run(ctx, client, []string{key}, snapshot).Int64()
	if err != nil {
		return false, challengeFailure(err, "cache.remove_matching")
	}
	return removed == 1, nil
}

// Take 原子性消耗缓存中的一次性质询
func Take(ctx context.Context, kind, id string, dst any) error {
	client := ForContext(ctx).Redis
	if client == nil {
		return apperrors.ErrCacheUnavailable
	}
	key, err := Key(kind, id)
	if err != nil {
		return err
	}
	data, err := takeScript.Run(ctx, client, []string{key}).Text()
	if err != nil {
		return challengeFailure(err, "cache.consume")
	}
	return model.DecodeStoredJSON([]byte(data), dst)
}

var limitScript = redis.NewScript(`
local count = redis.call('INCR', KEYS[1])
if count == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end
return count
`)

// Allow 原子性地检查和更新命名空间请求限流
func Allow(ctx context.Context, kind, id string, limit int, window time.Duration) (bool, error) {
	client := ForContext(ctx).Redis
	if client == nil {
		return false, apperrors.WithContext(apperrors.ErrCacheUnavailable, "cache.limit")
	}
	if limit < 1 || window < time.Millisecond {
		return false, apperrors.WithContext(apperrors.ErrRequestRateLimitInvalid, "cache.limit")
	}
	key, err := Key(data.StrConcat("limit:", kind), id)
	if err != nil {
		return false, err
	}
	count, err := limitScript.Run(ctx, client, []string{key}, window.Milliseconds()).Int64()
	if err != nil {
		return false, apperrors.WithContext(apperrors.WithCause(apperrors.ErrCacheUnavailable, err), "cache.limit")
	}
	return count <= int64(limit), nil
}

// challengeFailure 对缓存未命中的情况进行分类，并记录基础设施故障
func challengeFailure(err error, operation string) error {
	fault := apperrors.ErrCacheUnavailable
	if errors.Is(err, redis.Nil) {
		fault = apperrors.ErrRecordNotFound
	}
	return apperrors.WithContext(apperrors.WithCause(fault, err), operation)
}
