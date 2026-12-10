package cron

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/logger"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	"github.com/go-co-op/gocron"
	"github.com/lib/pq"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// observeLogs 用观察者替代一个测试的过程记录器
func observeLogs(t *testing.T, level zapcore.Level) *observer.ObservedLogs {
	t.Helper()
	previous := logger.L
	core, entries := observer.New(level)
	logger.L = zap.New(core)
	t.Cleanup(func() { logger.L = previous })
	return entries
}

// TestScheduledFailureRetainsCause 验证实际的工作协程边界日志，以确保安全诊断的完整性
func TestScheduledFailureRetainsCause(t *testing.T) {
	entries := observeLogs(t, zap.ErrorLevel)
	cause := &pq.Error{Code: "08006", Message: "private database detail"}
	runDeliveryWorker(context.Background(), &deliveryWorker{operation: "delivery.messages", drain: func(context.Context) error {
		return apperrors.WithResourceID(apperrors.WithContext(cause, "database.claim"), "delivery_jobs")
	}})
	if entries.Len() != 1 {
		t.Fatal("worker did not log its failure exactly once")
	}

	fields := entries.All()[0].ContextMap()
	raw, err := json.Marshal(fields)
	text := string(raw)
	if err != nil || fields["operation"] != "delivery.messages" || fields["resource_id"] != "delivery_jobs" {
		t.Fatal("worker diagnostic incomplete", fields, err)
	}
	if !strings.Contains(text, "database.claim") || !strings.Contains(text, "08006") || strings.Contains(text, "private") {
		t.Fatal("worker diagnostic incomplete or unsafe", fields)
	}
}

// TestScheduledPanicIsRecoveredAndReportedOnce 验证一个处于恐慌状态的任务，既不终止该过程，也不会泄露其值
func TestScheduledPanicIsRecoveredAndReportedOnce(t *testing.T) {
	entries := observeLogs(t, zap.ErrorLevel)
	cause := &pq.Error{Code: "XX000", Message: "private panic detail"}
	completed := 0

	for _, value := range []any{"private panic text", cause, 42} {
		guarded(context.Background(), "delivery.messages", func(context.Context) { panic(value) })()
		completed++
	}
	guarded(context.Background(), "delivery.messages", func(context.Context) { completed++ })()
	if completed != 4 || entries.Len() != 3 {
		t.Fatal("panicking tasks were not recovered and reported once each", completed, entries.Len())
	}

	// 检查报告中的任务名称和值类型，不包括值本身
	for index, kind := range []string{"string", "*pq.Error", "int"} {
		entry := entries.All()[index]
		fields := entry.ContextMap()
		raw, _ := json.Marshal(fields)
		if entry.Message != "scheduled task panicked" || fields["operation"] != "delivery.messages" || fields["panic_type"] != kind ||
			fields["error_code"] != apperrors.ErrBackgroundTaskPanic.Code() || fields["stack"] == "" {
			t.Fatal("panic report incomplete", fields)
		}
		if strings.Contains(string(raw), "private panic") {
			t.Fatal("panic report disclosed the panic value")
		}
	}
	if !strings.Contains(entries.All()[1].ContextMap()["stack"].(string), "TestScheduledPanicIsRecoveredAndReportedOnce") {
		t.Fatal("panic report lost the stack of the failing task")
	}
}

// TestSchedulerRecoversPanicsInRegisteredTasks 通过真实调度器协程进行恢复验证
func TestSchedulerRecoversPanicsInRegisteredTasks(t *testing.T) {
	entries := observeLogs(t, zap.ErrorLevel)
	scheduler := gocron.NewScheduler(time.UTC)
	ran := make(chan struct{}, 4)
	task := guarded(context.Background(), "maintenance.clean", func(context.Context) {
		ran <- struct{}{}
		panic(errors.New("scheduled fixture panic"))
	})
	if _, err := scheduler.Every(20).Milliseconds().Do(task); err != nil {
		t.Fatal(err)
	}
	scheduler.StartAsync()
	defer scheduler.Stop()

	for range 2 {
		select {
		case <-ran:
		case <-time.After(2 * time.Second):
			t.Fatal("scheduler stopped running the task after a panic")
		}
	}
	scheduler.Stop()
	if entries.Len() < 2 {
		t.Fatal("scheduler panics were not reported", entries.Len())
	}
}

// TestCleanupCancelsRunningTasksBeforeWaiting 验证是否阻止了调度器中断正在进行的任务
func TestCleanupCancelsRunningTasksBeforeWaiting(t *testing.T) {
	entries := observeLogs(t, zap.InfoLevel)
	scheduler := gocron.NewScheduler(time.UTC)
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})
	worker := &deliveryWorker{operation: "delivery.webhooks", drain: func(ctx context.Context) error {
		close(started)
		<-ctx.Done()
		return apperrors.WithCause(apperrors.ErrDeliveryQueue, ctx.Err())
	}}
	task := guarded(ctx, worker.operation, func(ctx context.Context) { runDeliveryWorker(ctx, worker) })
	if _, err := scheduler.Every(1).Hour().Do(task); err != nil {
		t.Fatal(err)
	}

	// 将调度器设置为运行状态，并等待任务阻塞
	lifecycle.Lock()
	lifecycle.scheduler, lifecycle.cancel = scheduler, cancel
	lifecycle.Unlock()
	scheduler.StartAsync()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("scheduled task did not start")
	}

	// 停止调度器，并要求用户返回提示，同时不生成错误报告
	stopped := make(chan struct{})
	go func() { Cleanup(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("scheduler waited for a task that ignores shutdown")
	}
	for _, entry := range entries.All() {
		if entry.Level >= zap.ErrorLevel {
			t.Fatal("shutdown interruption was reported as a failure", entry.Message)
		}
	}
	if entries.FilterMessage("scheduled task interrupted").Len() != 1 {
		t.Fatal("interrupted task was not noted once")
	}

	// 检查在停止后安排的任务是否永远不会启动，第二次停止是无害的
	ran := false
	guarded(ctx, "delivery.messages", func(context.Context) { ran = true })()
	Cleanup()
	if ran {
		t.Fatal("task started after the scheduler stopped")
	}
}
