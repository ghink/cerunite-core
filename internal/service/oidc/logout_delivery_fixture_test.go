package oidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
)

// newLogoutDeliveryFixture 准备一个迁移后的队列和一个签名快照
func newLogoutDeliveryFixture(t *testing.T) *issuanceFixture {
	t.Helper()
	fixture := newIssuanceFixture(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)

	if err != nil {
		t.Fatal(err)
	}

	fixture.storage.keys.Store(&keyState{signer: signingKey{key: key, id: "delivery-test"}})
	return fixture
}

// enqueueLogoutRecipient 为配置的端点应用存储独立的注销任务
func enqueueLogoutRecipient(t *testing.T, fixture *issuanceFixture, endpoint string, count int) []int64 {
	t.Helper()
	client := &model.Client{
		ID:                   security.Token(),
		Name:                 "Delivery recipient",
		Kind:                 "public",
		Redirects:            []string{},
		LogoutRedirects:      []string{},
		BackchannelLogoutURI: endpoint,
	}

	if _, err := fixture.engine.Insert(client); err != nil {
		t.Fatal(err)
	}

	ids := make([]int64, 0, count)

	for range count {
		var id int64
		err := fixture.engine.DB().QueryRow(`INSERT INTO oidc_logout_jobs(sid,subject,client_id,logout_version,endpoint)
   SELECT $1,'delivery-subject',id,logout_version,backchannel_logout_uri FROM oidc_clients WHERE id=$2 RETURNING id`, security.Token(), client.ID).Scan(&id)

		if err != nil {
			t.Fatal(err)
		}

		ids = append(ids, id)
	}

	return ids
}

// logoutTestResponse 返回一次性使用的空接收响应
func logoutTestResponse(status int) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}}
}

// awaitLogoutSignal 与受控投递传输层进行同步
func awaitLogoutSignal(t *testing.T, signal <-chan struct{}, description string) {
	t.Helper()

	select {
	case <-signal:
	case <-time.After(3 * time.Second):
		t.Fatal(description)
	}
}

// assertLogoutJob 仅检查非敏感的持久投递状态
func assertLogoutJob(t *testing.T, fixture *issuanceFixture, id int64, state, result string, attempts int) {
	t.Helper()
	var actualState, actualResult, lease string
	var actualAttempts int
	err := fixture.engine.DB().QueryRow("SELECT state,last_result,attempts,lease_token FROM oidc_logout_jobs WHERE id=$1", id).
		Scan(&actualState, &actualResult, &actualAttempts, &lease)

	if err != nil || actualState != state || actualResult != result || actualAttempts != attempts || lease != "" {
		t.Fatal("unexpected persisted logout outcome", actualState, actualResult, actualAttempts, err)
	}
}

// startLogoutDrain 在测试数据清理过程中启动一个受控的投递批次，并在该过程中加入该批次
func startLogoutDrain(t *testing.T, fixture *issuanceFixture, client *http.Client) (context.CancelFunc, <-chan error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	joined := make(chan struct{})
	go func() { done <- fixture.storage.drainLogout(ctx, client); close(joined) }()
	t.Cleanup(func() { cancel(); awaitLogoutSignal(t, joined, "logout worker outlived cancellation") })
	return cancel, done
}

// startLogoutProcess 将某个声明性的租约与批次调度器分离，以便进行受控接管检查
func startLogoutProcess(t *testing.T, fixture *issuanceFixture, client *http.Client) (context.CancelFunc, <-chan error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	job, err := claimLogout(ctx)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	done := make(chan error, 1)
	joined := make(chan struct{})
	go func() { done <- fixture.storage.processLogout(ctx, job, client); close(joined) }()
	t.Cleanup(func() { cancel(); awaitLogoutSignal(t, joined, "logout attempt outlived cancellation") })
	return cancel, done
}
