package auth

import (
	"context"
	"strconv"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"github.com/redis/go-redis/v9"
	"go.gh.ink/json"
)

// codeAttemptScript 仅统计错误的凭证，并原子性地处理当前证据
var codeAttemptScript = redis.NewScript(`
local value=redis.call('GET',KEYS[1])
if not value or value~=ARGV[1] then return 0 end
local ttl=redis.call('PTTL',KEYS[1])
local failures=tonumber(redis.call('GET',KEYS[2]) or '0')
if ttl<1 or failures>=5 then return 0 end
if ARGV[2]=='false' then
 failures=redis.call('INCR',KEYS[2])
 if failures==1 then redis.call('PEXPIRE',KEYS[2],ttl) end
 if failures>=5 then redis.call('DEL',KEYS[1]) end
 return 0
end
if ARGV[3]=='true' then redis.call('DEL',KEYS[1],KEYS[2]) end
return 1
`)

// acceptCodeAttempt 在提交凭证结果之前，会重新检查缓存中的原始质询
func acceptCodeAttempt(ctx context.Context, id string, challenge *CodeChallenge, valid, consume bool) error {
	if cache.ForContext(ctx).Redis == nil {
		return apperrors.WithContext(apperrors.ErrCacheUnavailable, "authentication.code.verify")
	}

	raw, err := json.Marshal(challenge)

	if err != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrInternal, err), "authentication.code.encode")
	}

	// 将挑战快照和本次验证结果一并交给 Redis，避免并发尝试覆盖彼此的状态
	challengeKey, err := cache.Key("code", id)
	if err != nil {
		return err
	}
	failureKey, err := cache.Key("code-failure", id)
	if err != nil {
		return err
	}
	accepted, err := codeAttemptScript.Run(ctx, cache.ForContext(ctx).Redis,
		[]string{challengeKey, failureKey}, string(raw), strconv.FormatBool(valid), strconv.FormatBool(consume)).Int64()

	if err != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrCacheUnavailable, err), "authentication.code.verify")
	}

	if accepted != 1 {
		return apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.accept_code_attempt")
	}

	return nil
}
