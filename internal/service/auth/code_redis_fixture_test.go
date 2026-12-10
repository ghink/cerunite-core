package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"os"
	"strings"
	"sync"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/testutil/testenv"
	"github.com/redis/go-redis/v9"
	"go.gh.ink/cask"
)

// codeRedisKeys 仅记录被单个独立验证数据片段触发的键
type codeRedisKeys struct {
	mu   sync.Mutex
	keys map[string]bool
}

// newCodeRedisFixture 通过独立的 MAC 命名空间创建真实的 Redis 状态，并精确清理密钥
func newCodeRedisFixture(t *testing.T) *redis.Client {
	t.Helper()
	address := os.Getenv("CERUNITE_TEST_REDIS")

	if address == "" {
		testenv.Unavailable(t, "set CERUNITE_TEST_REDIS for verification integration tests")
	}

	// 隔离测试数据命名空间，同时不删除无关的 Redis 数据
	key := make([]byte, 32)

	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}

	if err := security.Init(base64.StdEncoding.EncodeToString(key), 2); err != nil {
		t.Fatal(err)
	}

	previousR, previousC := cache.R, cache.C
	client := redis.NewClient(&redis.Options{Addr: address, DB: 11, MaxRetries: -1})
	recorder := &codeRedisKeys{keys: map[string]bool{}}
	client.AddHook(recorder)
	var err error
	cache.R = client
	cache.C, err = cask.New(client, "cerunite")

	if err != nil {
		client.Close()
		cache.R, cache.C = previousR, previousC
		t.Fatal(err)
	}

	t.Cleanup(func() {
		recorder.mu.Lock()
		keys := make([]string, 0, len(recorder.keys))

		for key := range recorder.keys {
			keys = append(keys, key)
		}

		recorder.mu.Unlock()

		if len(keys) > 0 {
			if err := client.Del(context.Background(), keys...).Err(); err != nil {
				t.Error("verification fixture cleanup failed", err)
			}
		}

		client.Close()
		cache.R, cache.C = previousR, previousC
	})

	if err := client.Ping(context.Background()).Err(); err != nil {
		t.Fatal(err)
	}

	return client
}

// DialHook 保留真实的 Redis 连接
func (recorder *codeRedisKeys) DialHook(next redis.DialHook) redis.DialHook { return next }

// ProcessHook 在执行实际命令之前，先记录脚本和直接密钥
func (recorder *codeRedisKeys) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		args := cmd.Args()
		var keys []any

		switch cmd.Name() {
		case "evalsha", "eval":
			count, ok := args[2].(int)
			if ok && count > 0 && len(args) >= 3+count {
				keys = args[3 : 3+count]
			}
		case "get", "set", "pttl", "pexpire", "exists":
			keys = args[1:2]
		case "del":
			keys = args[1:]
		}

		recorder.mu.Lock()

		for _, value := range keys {
			if key, ok := value.(string); ok && strings.HasPrefix(key, "cerunite:") {
				recorder.keys[key] = true
			}
		}

		recorder.mu.Unlock()
		return next(ctx, cmd)
	}
}

// ProcessPipelineHook 为测试数据保留 Redis 管道执行功能
func (recorder *codeRedisKeys) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}
