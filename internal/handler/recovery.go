package handler

import (
	"fmt"
	"path/filepath"
	"runtime"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/requestid"
	"github.com/gofiber/utils/v2"
	"go.gh.ink/toolbox/xfmt"
)

// requestPanicKey 标识用于请求日志的安全恐慌元数据
type requestPanicKey struct{}

// requestPanic 包含值类型和数据栈位置，但不包含运行时参数值
type requestPanic struct {
	kind  string
	stack []string
}

// registerRequestBoundary 将 panic 恢复操作限制在单个请求日志处理的边界内
func registerRequestBoundary(app *fiber.App) {
	app.Use(requestid.New(requestid.Config{Generator: utils.UUIDv4}))
	app.Use(requestLog)
	app.Use(recoverRequest)
}

// recoverRequest 将处理程序异常转换为分类错误，同时不暴露异常值
func recoverRequest(c fiber.Ctx) error {
	return guardRequest(c, "http.handler", c.Next)
}

// guardRequest 记录安全的恐慌上下文，并返回一个机密失败信息
func guardRequest(c fiber.Ctx, operation string, work func() error) (err error) {
	defer func() {
		if value := recover(); value != nil {
			c.Locals(requestPanicKey{}, requestPanic{kind: fmt.Sprintf("%T", value), stack: panicLocations()})
			err = apperrors.ErrHandlerPanic
			if cause, ok := value.(error); ok {
				err = apperrors.WithCause(apperrors.ErrHandlerPanic, cause)
			}
			err = apperrors.WithContext(err, operation)
		}
	}()
	return work()
}

// panicLocations 捕获有界函数和文件位置，无需参数或源代码行
func panicLocations() []string {
	pcs := make([]uintptr, 24)
	count := runtime.Callers(3, pcs)
	frames := runtime.CallersFrames(pcs[:count])
	locations := []string{}
	for {
		frame, more := frames.Next()
		locations = append(locations, xfmt.Sprintf("%s %s:%d", frame.Function, filepath.Base(frame.File), frame.Line))
		if !more {
			return locations
		}
	}
}
