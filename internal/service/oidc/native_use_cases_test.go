package oidc

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/nativeflow"
)

// TestNativeUseCasesKeepProofAheadOfPrincipalQuota 验证输入凭证，轮询并重试元数据，但无响应
func TestNativeUseCasesKeepProofAheadOfPrincipalQuota(t *testing.T) {
	fixture := newNativeFixture(t)
	_, client, connection, _, _ := fixture.seed(t)
	start := fixture.begin(t, client, connection, "typed")
	proof := nativeflow.Proof{Handle: start.handle, ClientID: client.ID, Verifier: start.verifier}
	ctx := context.Background()

	result, err := PollNativeLogin(ctx, proof)
	if err != nil || result != (nativeflow.Result{Status: "pending"}) {
		t.Fatal("pending interaction did not return its status alone", err)
	}

	request := new(nativeRequest)
	found, err := fixture.engine.Context(ctx).Where("handle_hash=?", security.Digest(start.handle)).Get(request)
	if err != nil || !found {
		t.Fatal("native request fixture was not stored", err)
	}
	key := testutil.Must(cache.Key("limit:native-principal", strings.Join([]string{client.ID, request.SubjectHash}, "\x00")))
	if err := cache.R.Set(ctx, key, 120, time.Minute).Err(); err != nil {
		t.Fatal("could not seed native principal quota", err)
	}

	_, err = PollNativeLogin(ctx, proof)
	var retry *apperrors.RetryError
	if !errors.Is(err, apperrors.ErrRequestRateLimited) || !errors.As(err, &retry) || retry.After != time.Minute {
		t.Fatal("principal quota did not preserve its rate limit category and delay", err)
	}
	proof.Verifier = security.Token()
	if _, err = PollNativeLogin(ctx, proof); !errors.Is(err, apperrors.ErrNativeLoginExpired) {
		t.Fatal("invalid proof exposed the principal's quota state", err)
	}
}
