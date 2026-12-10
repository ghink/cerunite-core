package oidc

import (
	"context"
	"io"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"go.gh.ink/toolbox/xfmt"
)

// logoutUnreadBody 记录是否对不可信的接收者主体进行了检查或关闭操作
type logoutUnreadBody struct{ reads, closes atomic.Int32 }

// Read 记录对接收方控制响应数据的非法尝试
func (body *logoutUnreadBody) Read([]byte) (int, error) { body.reads.Add(1); return 0, io.EOF }

// Close 不消耗接收者响应内容地释放接收者响应
func (body *logoutUnreadBody) Close() error { body.closes.Add(1); return nil }

// TestLogoutResponsesAcceptOnlyDocumentedSuccess 保留重试分类，且从不读取响应体
func TestLogoutResponsesAcceptOnlyDocumentedSuccess(t *testing.T) {
	fixture := newLogoutDeliveryFixture(t)
	ids := map[int]int64{}

	for _, status := range []int{200, 204, 202, 302, 400, 408, 429, 500} {
		ids[status] = enqueueLogoutRecipient(t, fixture, xfmt.Sprintf("https://rp.example/status/%d", status), 1)[0]
	}

	body := new(logoutUnreadBody)
	var deadlines atomic.Int32
	client := &http.Client{Transport: logoutTransport(func(r *http.Request) (*http.Response, error) {
		deadline, ok := r.Context().Deadline()

		if ok && time.Until(deadline) <= 8*time.Second && time.Until(deadline) > 0 {
			deadlines.Add(1)
		}

		status, _ := strconv.Atoi(r.URL.Path[len("/status/"):])
		return &http.Response{StatusCode: status, Body: body, Header: http.Header{}}, nil
	})}

	// 分类每个独立的接收者，无需检查其主体
	if err := fixture.storage.drainLogout(context.Background(), client); err != nil {
		t.Fatal(err)
	}

	for status, id := range ids {
		state := "failed"

		if status == 200 || status == 204 {
			state = "delivered"
		}

		if status == 408 || status == 429 || status >= 500 {
			state = "pending"
		}

		assertLogoutJob(t, fixture, id, state, xfmt.Sprintf("http_%d", status), 1)
	}

	if body.reads.Load() != 0 || body.closes.Load() != 8 || deadlines.Load() != 8 {
		t.Fatal("logout response ownership or deadline changed", body.reads.Load(), body.closes.Load(), deadlines.Load())
	}
}

// TestLogoutWorkerAndBatchBounds 在保持十个任务的批次限制的同时，限制同时进行的请求数量
func TestLogoutWorkerAndBatchBounds(t *testing.T) {
	fixture := newLogoutDeliveryFixture(t)

	for index := range 12 {
		enqueueLogoutRecipient(t, fixture, xfmt.Sprintf("https://bounded.example/%d", index), 1)
	}

	started := make(chan struct{}, 12)
	release := make(chan struct{})
	var active, maximum, calls atomic.Int32
	client := &http.Client{Transport: logoutTransport(func(r *http.Request) (*http.Response, error) {
		current := active.Add(1)
		calls.Add(1)
		defer active.Add(-1)

		for value := maximum.Load(); current > value; value = maximum.Load() {
			if maximum.CompareAndSwap(value, current) {
				break
			}
		}

		started <- struct{}{}

		select {
		case <-release:
			return logoutTestResponse(200), nil
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	})}
	// 在检查整个批次大小之前，先保留第一波数据
	_, done := startLogoutDrain(t, fixture, client)

	for range 4 {
		awaitLogoutSignal(t, started, "delivery did not use its independent workers")
	}

	close(release)

	if err := awaitError(t, done); err != nil {
		t.Fatal(err)
	}

	if maximum.Load() != 4 || calls.Load() != 10 {
		t.Fatal("logout concurrency or batch bound changed", maximum.Load(), calls.Load())
	}
}
