package policy

import (
	"context"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"github.com/redis/go-redis/v9"
)

var failureScript = redis.NewScript(`
if redis.call('EXISTS', KEYS[2]) == 1 then return redis.call('PTTL', KEYS[2]) end
local n=redis.call('INCR',KEYS[1])
if n==1 then redis.call('PEXPIRE',KEYS[1],ARGV[2]) end
if n>=tonumber(ARGV[1]) then redis.call('SET',KEYS[2],'1','PX',ARGV[3]);redis.call('DEL',KEYS[1]);return tonumber(ARGV[3]) end
return 0
`)

// Locked 返回剩余的锁定持续时间
func Locked(ctx context.Context, identifier string) (time.Duration, error) {
	identifier = strings.ToLower(identifier)
	if cache.ForContext(ctx).Redis == nil {
		return 0, apperrors.ErrPolicyCacheUnavailable
	}

	key, err := cache.Key("identifier-lock", identifier)
	if err != nil {
		return 0, err
	}
	ttl, err := cache.ForContext(ctx).Redis.PTTL(ctx, key).Result()

	if err != nil {
		return 0, apperrors.WithContext(apperrors.WithCause(apperrors.ErrPolicyCacheUnavailable, err), "policy.lockout.read")
	}

	if ttl < 0 {
		return 0, nil
	}

	return ttl, nil
}

// Failure 记录失败的身份验证，并应用锁定策略
func Failure(ctx context.Context, identifier string) error {
	identifier = strings.ToLower(identifier)
	p, err := Get(ctx)

	if err != nil {
		return err
	}

	if cache.ForContext(ctx).Redis == nil {
		return apperrors.ErrPolicyCacheUnavailable
	}

	failureKey, lockKey, err := identifierKeys(identifier)
	if err != nil {
		return err
	}

	// 在 Redis 中一并更新失败计数和锁定状态，使并发失败按同一规则计入
	err = failureScript.Run(
		ctx,
		cache.ForContext(ctx).Redis,
		[]string{failureKey, lockKey},
		p.LockoutAttempts,
		time.Duration(p.LockoutWindowMinutes)*time.Minute/time.Millisecond,
		time.Duration(p.LockoutMinutes)*time.Minute/time.Millisecond,
	).Err()
	return apperrors.WithContext(apperrors.WithCause(apperrors.ErrPolicyCacheUnavailable, err), "policy.lockout.failure")
}

// ClearFailures 清除失败的身份验证计数器
func ClearFailures(ctx context.Context, identifier string) error {
	identifier = strings.ToLower(identifier)
	if cache.ForContext(ctx).Redis == nil {
		return apperrors.ErrPolicyCacheUnavailable
	}

	key, err := cache.Key("identifier-fail", identifier)
	if err != nil {
		return err
	}
	return apperrors.WithContext(
		apperrors.WithCause(apperrors.ErrPolicyCacheUnavailable, cache.ForContext(ctx).Redis.Del(ctx, key).Err()),
		"policy.lockout.clear",
	)
}

// Unlock 清除锁定和密码尝试计数器
func Unlock(ctx context.Context, identifier string) error {
	return UnlockIdentifiers(ctx, identifier)
}

// UnlockIdentifiers 在一次 Redis 操作中清除所有提供的登录标识符
func UnlockIdentifiers(ctx context.Context, identifiers ...string) error {
	keys := make([]string, 0, 3*len(identifiers))
	seen := map[string]bool{}

	for _, identifier := range identifiers {
		identifier = strings.ToLower(identifier)
		if identifier == "" || seen[identifier] {
			continue
		}

		// 同一登录标识只清理一次，同时收集与它相关的限流键
		seen[identifier] = true
		failKey, lockKey, err := identifierKeys(identifier)
		if err != nil {
			return err
		}
		rateKey, err := cache.Key("limit:password-id", security.Digest(identifier))
		if err != nil {
			return err
		}
		keys = append(keys, failKey, lockKey, rateKey)
	}

	if len(keys) == 0 {
		return nil
	}

	if cache.ForContext(ctx).Redis == nil {
		return apperrors.WithContext(apperrors.ErrPolicyCacheUnavailable, "policy.lockout.unlock")
	}

	return apperrors.WithContext(apperrors.WithCause(apperrors.ErrPolicyCacheUnavailable,
		cache.ForContext(ctx).Redis.Del(ctx, keys...).Err()), "policy.lockout.unlock")
}

// identifierKeys 同时获取失败的尝试计数器和锁定的密钥
func identifierKeys(identifier string) (string, string, error) {
	failure, err := cache.Key("identifier-fail", identifier)
	if err != nil {
		return "", "", err
	}
	lock, err := cache.Key("identifier-lock", identifier)
	return failure, lock, err
}
