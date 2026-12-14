package auth

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
)

// TestVerifiedCodeConsumption 验证复核同一份已通过的验证证据不会扣减剩余尝试次数
func TestVerifiedCodeConsumption(t *testing.T) {
	newCodeRedisFixture(t)
	ctx := context.Background()
	id, challenge := putCodeProof(t, "contact")

	verified, err := VerifyCode(ctx, id, "123456", "contact", "browser", "account", false)
	if err != nil {
		t.Fatal(err)
	}

	// 拒绝一个过期的快照，但不移除其更新的替代版本
	replacement := challenge
	replacement.UserID = "another-account"

	if err := cache.Put(ctx, "code", id, replacement, time.Minute); err != nil {
		t.Fatal(err)
	}

	if err := ConsumeCode(ctx, id, verified); !errors.Is(err, apperrors.ErrAuthenticationDenied) {
		t.Fatal("stale evidence consumed a replacement challenge", err)
	}

	var retained CodeChallenge

	if err := cache.Get(ctx, "code", id, &retained); err != nil || retained != replacement {
		t.Fatal("replacement challenge was removed", err)
	}

	if err := cache.Put(ctx, "code", id, challenge, time.Minute); err != nil {
		t.Fatal(err)
	}

	if err := cache.R.Set(ctx, testutil.Must(cache.Key("code-failure", id)), 4, time.Minute).Err(); err != nil {
		t.Fatal(err)
	}

	if err := ConsumeCode(ctx, id, verified); err != nil {
		t.Fatal("valid evidence lost its remaining attempt", err)
	}

	if count, err := cache.R.Exists(ctx, testutil.Must(cache.Key("code", id)), testutil.Must(cache.Key("code-failure", id))).Result(); err != nil || count != 0 {
		t.Fatal("successful consumption retained proof or guess state", err)
	}
}

// TestStoredCodeConsumption 验证升级前签发的验证码仍能按原始字节核销
func TestStoredCodeConsumption(t *testing.T) {
	newCodeRedisFixture(t)
	ctx := context.Background()
	id, challenge := putCodeProof(t, "login")
	legacy := map[string]string{
		"Identifier": challenge.Identifier, "Purpose": challenge.Purpose, "Browser": challenge.Browser,
		"Hash": challenge.Hash, "Audience": challenge.Audience, "UserID": "account", "ClientID": "app",
	}
	if err := cache.Put(ctx, "code", id, legacy, time.Minute); err != nil {
		t.Fatal(err)
	}
	proof, err := VerifyCode(ctx, id, "123456", "login", "browser", "account", false)
	if err != nil || proof.UserID != "account" || proof.ClientID != "app" {
		t.Fatal("the stored challenge lost its binding", err)
	}
	if err = ConsumeCode(ctx, id, proof); err != nil {
		t.Fatal(err)
	}
	if err = ConsumeCode(ctx, id, proof); !errors.Is(err, apperrors.ErrAuthenticationDenied) {
		t.Fatal("the same challenge was consumed twice", err)
	}
}

// TestVerifiedCodeConsumptionSerialises 仅允许并发消费者一次性接受已验证的证据
func TestVerifiedCodeConsumptionSerialises(t *testing.T) {
	newCodeRedisFixture(t)
	id, verified := verifiedCodeProof(t, "contact")
	var accepted atomic.Int32
	var workers sync.WaitGroup
	failures := make(chan error, 24)

	for range 24 {
		workers.Go(func() {
			err := ConsumeCode(context.Background(), id, verified)

			if err == nil {
				accepted.Add(1)
			} else if !errors.Is(err, apperrors.ErrAuthenticationDenied) {
				failures <- err
			}
		})
	}

	workers.Wait()
	close(failures)

	for err := range failures {
		t.Fatal(err)
	}

	if accepted.Load() != 1 {
		t.Fatal("verified evidence was not consumed exactly once", accepted.Load())
	}
}

// TestVerifiedCodeConsumptionUnavailable 保留基础设施的成因，并拒绝缺乏证据的情况
func TestVerifiedCodeConsumptionUnavailable(t *testing.T) {
	client := newCodeRedisFixture(t)
	id, verified := verifiedCodeProof(t, "contact")

	if err := ConsumeCode(context.Background(), id, nil); !errors.Is(err, apperrors.ErrAuthenticationDenied) {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := ConsumeCode(ctx, id, verified)

	if !errors.Is(err, apperrors.ErrCacheUnavailable) || !errors.Is(err, context.Canceled) {
		t.Fatal("consumption discarded its infrastructure cause", err)
	}

	if found, err := client.Exists(context.Background(), testutil.Must(cache.Key("code", id))).Result(); err != nil || found != 1 {
		t.Fatal("cancelled consumption removed live evidence", err)
	}
}
