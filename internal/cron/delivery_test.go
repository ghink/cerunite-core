package cron

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// TestDeliveryWorkersAreIndependent 验证队列仍在执行时跳过本轮调度，其他队列可按时运行
func TestDeliveryWorkersAreIndependent(t *testing.T) {
	ctx := context.Background()
	started, release, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	slow := &deliveryWorker{operation: "delivery.webhooks", drain: func(context.Context) error {
		calls.Add(1)
		close(started)
		<-release
		return nil
	}}
	go func() { runDeliveryWorker(ctx, slow); close(finished) }()
	<-started
	defer func() { close(release); <-finished }()

	overlap := make(chan struct{})
	go func() { runDeliveryWorker(ctx, slow); close(overlap) }()
	select {
	case <-overlap:
	case <-time.After(time.Second):
		t.Fatal("busy queue did not skip overlapping run")
	}

	message := make(chan struct{})
	runDeliveryWorker(ctx, &deliveryWorker{operation: "delivery.messages", drain: func(context.Context) error { close(message); return nil }})
	select {
	case <-message:
	case <-time.After(time.Second):
		t.Fatal("message worker waited for webhook worker")
	}
	if calls.Load() != 1 {
		t.Fatal("same queue ran concurrently")
	}
}
