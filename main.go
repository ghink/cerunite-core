// Command cerunite 运行账号和身份提供方或其维护命令
package main

import (
	"context"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/cron"
	"git.ghink.net/ghink/cerunite-core/internal/handler"
	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/infra/geolocation"
	"git.ghink.net/ghink/cerunite-core/internal/infra/logger"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/media"
	oidcsvc "git.ghink.net/ghink/cerunite-core/internal/service/oidc"
	"git.ghink.net/ghink/cerunite-core/internal/transport/browserpage"
	"github.com/gofiber/fiber/v3"
	"go.uber.org/zap"
)

// main 报告命令结果并在失败时退出
func main() {
	if e := newRootCommand().Execute(); e != nil {
		logger.WriteFailure(os.Stderr, apperrors.WithContext(e, "command.run"))
		os.Exit(1)
	}
}

// withDatabase 执行已配置的操作，并在返回时关闭其数据库和日志器
func withDatabase(load, operation func() error) error {
	if e := load(); e != nil {
		return apperrors.WithContext(e, "startup.config")
	}
	if e := logger.Init(); e != nil {
		return apperrors.WithContext(e, "startup.logging")
	}
	defer logger.Cleanup()
	if config.Get().Development {
		logger.L.Warn("development mode is restricted to loopback origins")
	}
	if e := database.Init(); e != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrDatabaseInitialisation, e), "startup.database")
	}
	defer database.Cleanup()
	return operation()
}

// migrateSchema 在提供服务或根据操作员请求时应用待定的数据库迁移
func migrateSchema() error {
	return apperrors.WithContext(database.Migrate(database.E), "startup.migrate")
}

// initialiseSecurity 加载配置好的密钥和密码并发限制
func initialiseSecurity() error {
	cfg := config.Get().Security
	return apperrors.WithContext(security.Init(cfg.EncryptionKey, cfg.PasswordConcurrency), "startup.security")
}

// serve 准备运行时依赖，启动 HTTP 服务并在退出时释放资源
func serve(ctx context.Context) error {
	// 先使数据库结构与当前版本一致，再加载依赖这些表的认证和页面服务
	if err := migrateSchema(); err != nil {
		return err
	}
	if err := initialiseSecurity(); err != nil {
		return err
	}
	if err := i18n.Init(); err != nil {
		return apperrors.WithContext(err, "startup.localisation")
	}
	if err := browserpage.Init(); err != nil {
		return apperrors.WithContext(err, "startup.browser_page")
	}
	warnProxyConfiguration(config.Get())

	// 页面模板就绪后初始化媒体和地理位置数据，已打开的数据库文件随服务退出关闭
	if e := media.Init(); e != nil {
		return apperrors.WithContext(e, "startup.media")
	}
	if e := geolocation.Default.Load(config.Get().Geolocation.DatabaseFile); e != nil {
		return apperrors.WithContext(e, "startup.geolocation")
	}
	defer geolocation.Default.Close()

	if e := cache.Init(); e != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrCacheInitialisation, e), "startup.cache")
	}
	defer cache.Cleanup()
	if e := oidcsvc.Init(); e != nil {
		return apperrors.WithContext(e, "startup.oidc")
	}
	if err := prepareLocalLab(ctx, database.E); err != nil {
		return apperrors.WithContext(err, "startup.lab")
	}

	// 缓存和 OIDC 服务就绪后启动后台任务，HTTP 服务退出时再停止调度
	if e := cron.Init(); e != nil {
		return apperrors.WithContext(e, "startup.scheduler")
	}
	defer cron.Cleanup()

	return listen(ctx)
}

// warnProxyConfiguration 解释空信任列表如何影响被代理的公共监听器
func warnProxyConfiguration(cfg *config.Config) {
	host, _, err := net.SplitHostPort(cfg.Server.Address)
	if err == nil && len(cfg.Server.TrustedProxies) == 0 && !strings.EqualFold(host, "localhost") && !net.ParseIP(host).IsLoopback() {
		logger.L.Warn("rate limits and audit records use the direct peer address when trusted proxies are empty")
	}
}

// listen 在监听器出现错误或收到关闭信号之前，持续处理请求
func listen(ctx context.Context) error {
	app := handler.New(config.Get(), handler.Runtime{Database: database.E, Cache: cache.ConfiguredStore()})
	errc := make(chan error, 1)
	go func() { errc <- app.Listen(config.Get().Server.Address) }()

	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	select {
	case e := <-errc:
		return apperrors.WithContext(e, "server.listen")
	case <-ctx.Done():
		logger.L.Info("shutting down", zap.String("service", "Cerunite"))
		return shutdown(app, cron.Cleanup)
	}
}

// shutdown 停止预定的工作，然后耗尽正在进行的 HTTP 请求
func shutdown(app *fiber.App, stopTasks func()) error {
	stopTasks()
	return apperrors.WithContext(app.ShutdownWithTimeout(10*time.Second), "server.shutdown")
}
