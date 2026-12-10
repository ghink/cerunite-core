package oidc

import (
	"net/http"
	"sync/atomic"
	"testing"
)

// TestLogoutExpiredLeaseFencesStaleCompletion 在之前的协程延迟返回时，保留替代协程的租约
func TestLogoutExpiredLeaseFencesStaleCompletion(t *testing.T) {
	fixture := newLogoutDeliveryFixture(t)
	ids := enqueueLogoutRecipient(t, fixture, "https://leased.example/logout", 1)
	started := make(chan struct{}, 2)
	releases := []chan struct{}{make(chan struct{}), make(chan struct{})}
	var calls atomic.Int32
	client := &http.Client{Transport: logoutTransport(func(r *http.Request) (*http.Response, error) {
		index := calls.Add(1) - 1

		if index > 1 {
			return logoutTestResponse(400), nil
		}

		started <- struct{}{}

		select {
		case <-releases[index]:
			return logoutTestResponse(204), nil
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	})}
	_, first := startLogoutProcess(t, fixture, client)
	awaitLogoutSignal(t, started, "original delivery did not begin")

	if _, err := fixture.engine.Exec("UPDATE oidc_logout_jobs SET lease_until=now()-interval '1 second' WHERE id=?", ids[0]); err != nil {
		t.Fatal(err)
	}

	_, second := startLogoutProcess(t, fixture, client)
	awaitLogoutSignal(t, started, "expired lease was not recovered")
	var lease string

	if err := fixture.engine.DB().QueryRow("SELECT lease_token FROM oidc_logout_jobs WHERE id=$1", ids[0]).Scan(&lease); err != nil {
		t.Fatal(err)
	}

	// 延迟的响应不得改变替换工作协程的所有权或尝试次数
	close(releases[0])

	if err := awaitError(t, first); err != nil {
		t.Fatal(err)
	}

	var owned bool

	if err := fixture.engine.DB().QueryRow("SELECT state='processing' AND lease_token=$1 AND attempts=2 FROM oidc_logout_jobs WHERE id=$2", lease, ids[0]).Scan(
		&owned,
	); err != nil || !owned {
		t.Fatal("stale completion replaced the current delivery lease", err)
	}

	close(releases[1])

	if err := awaitError(t, second); err != nil {
		t.Fatal(err)
	}

	assertLogoutJob(t, fixture, ids[0], "delivered", "http_204", 2)
}
