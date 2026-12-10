// Package cron 运行预定的维护和投递工作协程
package cron

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/logger"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/service/dynamic"
	"git.ghink.net/ghink/cerunite-core/internal/service/events"
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"
	"git.ghink.net/ghink/cerunite-core/internal/service/media"
	"git.ghink.net/ghink/cerunite-core/internal/service/oidc"

	"github.com/go-co-op/gocron"
	"go.uber.org/zap"
)

// mediaCleanupBudget 限制一次头像存储清理操作
const mediaCleanupBudget = 2 * time.Minute

// retentionBudget 限定一个完整的记录保留周期
const retentionBudget = 10 * time.Minute

// lifecycle 负责维护运行调度器以及负责取消其任务的函数
var lifecycle struct {
	sync.Mutex
	scheduler *gocron.Scheduler
	cancel    context.CancelFunc
}

// cleanMu 防止维护过程的重叠
var cleanMu sync.Mutex

// deliveryWorker 协调一个独立安排的队列
type deliveryWorker struct {
	mu        sync.Mutex
	operation string
	drain     func(context.Context) error
}

// deliveryWorkers 将消息、Webhook、注销和撤销调度分开
var deliveryWorkers = []*deliveryWorker{
	{operation: "delivery.link_requests", drain: auth.DrainLinkRequests},
	{operation: "delivery.messages", drain: events.DrainMessages},
	{operation: "delivery.webhooks", drain: events.DrainWebhooks},
	{operation: "delivery.logout", drain: oidc.DrainLogout},
	{operation: "delivery.revocations", drain: oidc.DrainFamilyRevocations},
}

// Init 启动预定的维护与投递任务
func Init() error {
	if !security.Ready() {
		return apperrors.WithContext(apperrors.ErrSecurityNotInitialised, "scheduler.init")
	}

	scheduler := gocron.NewScheduler(time.UTC)
	ctx, cancel := context.WithCancel(context.Background())

	// 所有任务登记成功后才发布调度器，登记失败时取消这次启动使用的上下文
	if err := schedule(ctx, scheduler); err != nil {
		cancel()
		return err
	}

	lifecycle.Lock()
	lifecycle.scheduler, lifecycle.cancel = scheduler, cancel
	lifecycle.Unlock()
	scheduler.StartAsync()
	return nil
}

// schedule 将每个任务注册为包含 panic 恢复和调度器生命周期的
func schedule(ctx context.Context, scheduler *gocron.Scheduler) error {
	if _, err := scheduler.Every(1).Hour().Do(guarded(ctx, "maintenance.clean", clean)); err != nil {
		return err
	}

	for _, worker := range deliveryWorkers {

		// 任务以调度器上下文运行选定的投递工作协程
		task := func(ctx context.Context) { runDeliveryWorker(ctx, worker) }
		if _, err := scheduler.Every(5).Seconds().Do(guarded(ctx, worker.operation, task)); err != nil {
			return err
		}
	}

	_, err := scheduler.Every(30).Seconds().Do(guarded(ctx, "platform.reconcile", reconcilePlatforms))
	return err
}

// guarded 负责一个任务，以跳过已停止的调度器并从其自身的 panic 中恢复
func guarded(ctx context.Context, operation string, task func(context.Context)) func() {
	return func() {
		if ctx.Err() != nil {
			return
		}
		defer recoverTask(operation)
		task(ctx)
	}
}

// recoverTask 当定时任务引发恐慌时，会触发一次 panic，并允许进程继续运行
func recoverTask(operation string) {
	value := recover()
	if value == nil {
		return
	}

	failure := error(apperrors.ErrBackgroundTaskPanic)
	if cause, ok := value.(error); ok {
		failure = apperrors.WithCause(apperrors.ErrBackgroundTaskPanic, cause)
	}
	fields := append(logger.FailureFields(apperrors.WithContext(failure, operation)),
		zap.String("panic_type", fmt.Sprintf("%T", value)), zap.Stack("stack"))
	logger.L.Error("scheduled task panicked", fields...)
}

// reconcilePlatforms 验证已配置的委派平台授权
func reconcilePlatforms(ctx context.Context) {
	platforms, err := identity.CurrentPlatform(ctx, "alipay")

	if err != nil {
		logTaskFailure(ctx, "platform.configuration", err)
		return
	}

	if platform := platforms.Alipay; platform != nil {
		ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()

		if err := platform.ReconcileDelegatedAuthorisations(ctx); err != nil {
			logTaskFailure(ctx, "platform.reconcile", err)
		}
	}
}

// Cleanup 取消正在运行的任务并停止维护调度器
func Cleanup() {
	lifecycle.Lock()
	scheduler, cancel := lifecycle.scheduler, lifecycle.cancel
	lifecycle.scheduler, lifecycle.cancel = nil, nil
	lifecycle.Unlock()

	if cancel != nil {
		cancel()
	}
	if scheduler != nil {
		scheduler.Stop()
	}
}

// clean 删除过期的身份验证记录，保留审计事件和退役的头像对象
func clean(ctx context.Context) {
	if !cleanMu.TryLock() {
		return
	}
	defer cleanMu.Unlock()

	// 在自身预算范围内回收头像对象
	mediaCtx, mediaCancel := context.WithTimeout(ctx, mediaCleanupBudget)
	if err := media.Cleanup(mediaCtx); err != nil {
		logTaskFailure(ctx, "media.cleanup", err)
	}
	mediaCancel()

	// 应用每条保留规则，每条规则在其自己的时间范围内执行
	retentionCtx, retentionCancel := context.WithTimeout(ctx, retentionBudget)
	if err := cleanRecords(retentionCtx); err != nil {
		logRetentionFailure(ctx, err)
	}
	retentionCancel()

	// 在单独的预算内移除未使用的动态应用
	dynamicCtx, dynamicCancel := context.WithTimeout(ctx, 30*time.Second)
	defer dynamicCancel()
	if _, err := dynamic.PruneUnused(dynamicCtx); err != nil {
		logTaskFailure(ctx, "maintenance.dynamic_clients", err)
	}
}

// runDeliveryWorker 在不与同一队列的后续运行产生重叠的情况下，清空一个队列
func runDeliveryWorker(ctx context.Context, worker *deliveryWorker) {
	if !worker.mu.TryLock() {
		return
	}

	defer worker.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()

	if err := worker.drain(ctx); err != nil {
		failure := apperrors.WithContext(apperrors.WithCause(apperrors.ErrDeliveryQueue, err), worker.operation)
		logTaskFailure(ctx, worker.operation, failure)
	}
}

// logTaskFailure 报告一次预定的失败，或记录由调度器中断的任务
func logTaskFailure(ctx context.Context, operation string, err error) {
	if errors.Is(ctx.Err(), context.Canceled) {
		logger.L.Info("scheduled task interrupted", zap.String("operation", operation))
		return
	}
	logger.L.Error("scheduled task failed", logger.FailureFields(apperrors.WithContext(err, operation))...)
}
