package auth

import (
	"context"
	"database/sql/driver"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"github.com/redis/go-redis/v9"
	"go.gh.ink/cask"
)

// codePolicyHook 为验证失败测试提供质询和策略回复
type codePolicyHook struct {
	t       *testing.T
	pending string
	cause   error
	taken   bool
}

// codeDeliveryHook 提供限流和失败投递质询清理回复
type codeDeliveryHook struct {
	codePolicyHook
	cleanupErr error
}

// ProcessHook 分离代码投递准备工作，并记录质询清理操作
func (h *codeDeliveryHook) ProcessHook(redis.ProcessHook) redis.ProcessHook {
	return func(_ context.Context, cmd redis.Cmder) error {
		switch cmd.Name() {
		case "pttl":
			cmd.(*redis.DurationCmd).SetVal(-2 * time.Millisecond)
		case "set":
			value := cmd.Args()[2]
			switch data := value.(type) {
			case []byte:
				h.pending = string(data)
			case string:
				h.pending = data
			default:
				h.t.Fatal("unexpected challenge encoding")
			}
			cmd.(*redis.StatusCmd).SetVal("OK")
		case "evalsha", "eval":
			key, _ := cmd.Args()[3].(string)
			if strings.Contains(key, ":code:") {
				h.taken = true

				if h.cleanupErr != nil {
					return h.cleanupErr
				}

				cmd.(*redis.Cmd).SetVal(h.pending)
			} else {
				cmd.(*redis.Cmd).SetVal(int64(0))
			}
		default:
			h.t.Fatal("unexpected code delivery command", cmd.Name())
		}

		return nil
	}
}

// DialHook 在确定性命令回复中保留 Redis 拨号操作
func (h *codePolicyHook) DialHook(next redis.DialHook) redis.DialHook { return next }

// ProcessHook 提供独立的验证响应和策略变更失败信息
func (h *codePolicyHook) ProcessHook(redis.ProcessHook) redis.ProcessHook {
	return func(_ context.Context, cmd redis.Cmder) error {
		switch cmd.Name() {
		case "get":
			cmd.(*redis.StringCmd).SetVal(h.pending)

		case "del":
			if h.cause != nil {
				return h.cause
			}
			cmd.(*redis.IntCmd).SetVal(1)

		case "evalsha", "eval":
			if h.cause != nil {
				return h.cause
			}
			args := cmd.Args()
			valid := args[len(args)-2] == "true"
			h.taken = valid && args[len(args)-1] == "true"
			accepted := int64(0)
			if valid {
				accepted = 1
			}
			cmd.(*redis.Cmd).SetVal(accepted)

		default:
			h.t.Fatal("unexpected verification command", cmd.Name())
		}

		return nil
	}
}

// ProcessPipelineHook 保留未使用的 Redis 管道行为
func (h *codePolicyHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

// TestCodeVerificationPreservesPolicyFailures 在接受或消耗质询之前检查缓存失败
func TestCodeVerificationPreservesPolicyFailures(t *testing.T) {
	if err := security.Init(base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901")), 1); err != nil {
		t.Fatal(err)
	}

	// 独立进行凭证验证和缓存失败保留操作
	for _, tc := range []struct {
		name  string
		code  string
		cause error
		want  error
	}{
		{"valid code", "123456", nil, nil},
		{"incorrect code", "654321", nil, apperrors.ErrAuthenticationDenied},
		{"failed failure counter", "654321", context.DeadlineExceeded, apperrors.ErrCacheUnavailable},
		{"failed proof consumption", "123456", context.DeadlineExceeded, apperrors.ErrCacheUnavailable},
	} {

		t.Run(tc.name, func(t *testing.T) {
			// 将每个测试数据凭证绑定到相同的浏览器和目的上
			raw, err := json.Marshal(
				CodeChallenge{
					Identifier: "user@example.test",
					Purpose:    "login",
					Audience:   "account",
					Hash:       testutil.Must(security.MAC("challenge:123456")),
					Browser:    security.Digest("browser"),
				},
			)

			if err != nil {
				t.Fatal(err)
			}

			hook := &codePolicyHook{t: t, pending: string(raw), cause: tc.cause}
			client := redis.NewClient(&redis.Options{Addr: "unused.invalid:6379", MaxRetries: -1})
			defer client.Close()
			client.AddHook(hook)
			previousR, previousC, previousE := cache.R, cache.C, database.E
			cache.R = client
			cache.C, err = cask.New(client, "cerunite")

			if err != nil {
				t.Fatal(err)
			}

			database.E = testutil.SQLEngine(t, testutil.SQLFixture{Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
				return testutil.SQLRows([]string{"value"}), nil
			}})
			defer func() { cache.R, cache.C, database.E = previousR, previousC, previousE }()
			challenge, err := VerifyCode(context.Background(), "challenge", tc.code, "login", "browser", "account", true)

			if !errors.Is(err, tc.want) || tc.cause != nil && !errors.Is(err, tc.cause) || (challenge != nil) != (tc.want == nil) || hook.taken != (tc.want == nil) {
				t.Fatal("verification discarded a policy failure or consumed invalid evidence", challenge, err, hook.taken)
			}
		})
	}
}

// TestFailedCodeDeliveryPreservesCleanupFailure 在通知被拒绝后，检查清理操作是否完成
func TestFailedCodeDeliveryPreservesCleanupFailure(t *testing.T) {
	if err := security.Init(base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901")), 1); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name  string
		cause error
	}{
		{"cleaned challenge", nil},
		{"already consumed challenge", redis.Nil},
		{"cleanup unavailable", apperrors.WithContext(context.DeadlineExceeded, "cache.cleanup")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hook := &codeDeliveryHook{t: t, cleanupErr: tc.cause}
			client := redis.NewClient(&redis.Options{Addr: "unused.invalid:6379", MaxRetries: -1})
			defer client.Close()
			client.AddHook(hook)
			previousR, previousC, previousE := cache.R, cache.C, database.E
			defer func() { cache.R, cache.C, database.E = previousR, previousC, previousE }()
			cache.R = client
			var err error
			cache.C, err = cask.New(client, "cerunite")

			if err != nil {
				t.Fatal(err)
			}

			database.E = testutil.SQLEngine(t, testutil.SQLFixture{Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
				return testutil.SQLRows([]string{"value"}), nil
			}, Exec: acceptCodeHistoryInsert(t)})
			// 未配置邮件，因此投递需要清理质询信息
			id, err := SendCode(context.Background(), "user@example.test", "login", "browser", "account", "", "127.0.0.1", SourceApplication{})

			if id != "" || !hook.taken || !errors.Is(err, apperrors.ErrMailNotConfigured) || strings.Contains(err.Error(), "\n") {
				t.Fatal("failed delivery left a challenge or unstable error", id, hook.taken, err)
			}

			if errors.Is(tc.cause, context.DeadlineExceeded) && (!errors.Is(err, tc.cause) || !errors.Is(err, apperrors.ErrCacheUnavailable)) {
				t.Fatal("failed delivery discarded cleanup outage", err)
			}
		})
	}
}

// acceptCodeHistoryInsert 让隔离的认证用例只接受终态投递记录的写入
func acceptCodeHistoryInsert(t *testing.T) func(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	t.Helper()
	return func(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
		if !strings.Contains(query, "INSERT INTO") || !strings.Contains(query, "delivery_jobs") {
			t.Fatal("unexpected operation while recording verification delivery")
		}
		return driver.RowsAffected(1), nil
	}
}
