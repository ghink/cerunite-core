package auth

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"github.com/redis/go-redis/v9"
	"go.gh.ink/toolbox/data"
)

// codeDeliveryQuotaScript 只有当每个都有容量时，才保留所有发送配额
var codeDeliveryQuotaScript = redis.NewScript(`
local wait=0
for index=1,#KEYS do
 local key=KEYS[index]
 local limit=tonumber(ARGV[index*2-1])
 if tonumber(redis.call('GET',key) or '0')>=limit then
  local ttl=redis.call('PTTL',key)
  if ttl<1 then ttl=tonumber(ARGV[index*2]) end
  wait=math.max(wait,ttl)
 end
end
if wait>0 then return wait end
for index=1,#KEYS do
 local key=KEYS[index]
 local count=redis.call('INCR',key)
 if count==1 then redis.call('PEXPIRE',key,ARGV[index*2]) end
end
return 0
`)

// limitCodeDelivery 同时保留调用者和目标方的配额，并选择适用时间最长的等待状态
func limitCodeDelivery(ctx context.Context, identifier string, rules []codeRateRule) error {
	if cache.ForContext(ctx).Redis == nil {
		return apperrors.WithContext(apperrors.ErrCacheUnavailable, "authentication.code.quota")
	}

	rules = append(rules, codeRateRule{"code-destination", security.Digest(identifier), 1, time.Minute},
		codeRateRule{"code-daily", security.Digest(identifier), 20, 24 * time.Hour})
	keys := make([]string, 0, len(rules))
	args := make([]any, 0, 2*len(rules))

	for _, rule := range rules {
		key, err := cache.Key(data.StrConcat("limit:", rule.kind), rule.key)
		if err != nil {
			return err
		}
		keys = append(keys, key)
		args = append(args, rule.limit, rule.window.Milliseconds())
	}

	// 在一次脚本调用中检查各项投递额度，返回等待时间时暂停发送
	wait, err := codeDeliveryQuotaScript.Run(ctx, cache.ForContext(ctx).Redis, keys, args...).Int64()

	if err != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrCacheUnavailable, err), "authentication.code.quota")
	}

	if wait > 0 {
		return apperrors.WithContext(apperrors.WithRetryAfter(apperrors.ErrAuthenticationRateLimited,
			time.Duration(min(wait, int64((24*time.Hour)/time.Millisecond)))*time.Millisecond), "authentication.code.quota")
	}

	return nil
}
