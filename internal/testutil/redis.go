package testutil

import (
	"context"
	"testing"

	"github.com/redis/go-redis/v9"
)

type rateLimitHook struct {
	t     *testing.T
	count int64
	cause error
}

// RateLimitRedis 创建一个具有确定性限制器响应且无网络访问的 Redis 客户端
func RateLimitRedis(t *testing.T, count int64, cause error) *redis.Client {
	t.Helper()
	client := redis.NewClient(&redis.Options{Addr: "unused.invalid:6379", MaxRetries: -1})
	client.AddHook(&rateLimitHook{t: t, count: count, cause: cause})
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// DialHook 在 测试数据 命令钩子之后保留客户端拨号操作
func (h *rateLimitHook) DialHook(next redis.DialHook) redis.DialHook { return next }

// ProcessHook 无需建立连接即可提供配置的 Lua 结果
func (h *rateLimitHook) ProcessHook(redis.ProcessHook) redis.ProcessHook {
	return func(_ context.Context, cmd redis.Cmder) error {
		if cmd.Name() != "evalsha" && cmd.Name() != "eval" {
			h.t.Fatalf("unexpected Redis command: %s", cmd.Name())
		}
		if h.cause != nil {
			return h.cause
		}
		cmd.(*redis.Cmd).SetVal(h.count)
		return nil
	}
}

// ProcessPipelineHook 拒绝意外的测试数据操作
func (h *rateLimitHook) ProcessPipelineHook(redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(context.Context, []redis.Cmder) error {
		h.t.Fatal("unexpected Redis pipeline")
		return nil
	}
}
