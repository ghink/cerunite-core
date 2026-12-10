package handler

import (
	"context"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"github.com/gofiber/fiber/v3"
	"xorm.io/xorm"
)

// Runtime 为每个服务器请求提供数据库和缓存
type Runtime struct {
	// Database 该服务器使用的引擎
	Database *xorm.Engine
	// Cache 存储此服务器的身份验证和速率限制状态
	Cache cache.Store
}

// runtimeKey 在应用构建过程中安装的服务器运行时
const runtimeKey = "cerunite.runtime"

// bindRuntime 将服务器运行时附加到请求上下文
func bindRuntime(ctx context.Context, app *fiber.App) context.Context {
	runtime, ok := fiber.GetState[Runtime](app.State(), runtimeKey)
	if !ok {
		return ctx
	}
	return cache.WithStore(database.WithEngine(ctx, runtime.Database), runtime.Cache)
}
