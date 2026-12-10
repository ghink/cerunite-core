package handler

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/requestid"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"git.ghink.net/ghink/cerunite-core/internal/infra/logger"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// requestWorkLimit 在服务器写入超时之前处理请求限制
const requestWorkLimit = 25 * time.Second

// requestLog 处理失败情况并记录一个经过清理的请求结果
func requestLog(c fiber.Ctx) error {
	start := time.Now()
	deadline, cancel := context.WithTimeout(bindRuntime(c.Context(), c.App()), requestWorkLimit)
	defer cancel()
	ctx, failure := logger.WithRequestFailure(deadline)
	c.SetContext(bindRoutePolicy(ctx, c))
	err := c.Next()

	if err != nil {
		// 单独处理取消和超时，使调用方可以辨认请求结束的原因
		if !apperrors.Known(err) && errors.Is(err, context.DeadlineExceeded) {
			err = apperrors.WithContext(apperrors.WithCause(apperrors.ErrServiceUnavailable, err), "http.request.deadline")
		}
		renderErr := guardRequest(c, "http.error.render", func() error {
			return c.App().Config().ErrorHandler(c, err)
		})
		if renderErr != nil {
			writeRequestFailureFallback(c)
			return logRequestResult(c, start, errors.Join(renderErr, err))
		}
	}

	if err == nil {
		err = failure.Retained()
	}

	if pageErr := guardRequest(c, "http.navigation.render", func() error { return renderNavigationFailure(c) }); pageErr != nil {
		if errors.Is(pageErr, apperrors.ErrHandlerPanic) {
			writeRequestFailureFallback(c)
			return logRequestResult(c, start, errors.Join(pageErr, err))
		}
		err = errors.Join(err, pageErr)
	}

	return logRequestResult(c, start, err)
}

// writeRequestFailureFallback 在演示失败后替换任何部分响应
func writeRequestFailureFallback(c fiber.Ctx) {
	response := c.Response()
	response.ResetBody()
	for _, header := range []string{"Content-Disposition", "Content-Encoding", "Content-Length", "Location", "Retry-After", "WWW-Authenticate"} {
		response.Header.Del(header)
	}
	setSecurityHeaders(c)
	c.Set("Content-Type", fiber.MIMETextPlainCharsetUTF8)
	_ = c.Status(fiber.StatusInternalServerError).SendString("Internal Server Error")
}

// logRequestResult 在协议和浏览器展示完成后，记录一个经过清理的请求结果
func logRequestResult(c fiber.Ctx, start time.Time, err error) error {
	status := c.Response().StatusCode()

	if err == nil && status >= 500 {
		err = apperrors.WithContext(apperrors.ErrInternal, "http.response")
	}

	if err != nil && len(apperrors.Describe(err).Operations) == 0 {
		err = apperrors.WithContext(err, "http.request")
	}

	// 在同一日志条目中记录传输结果和安全的应用上下文
	route := c.Route()
	routePath := route.Path
	if len(route.Handlers) == 0 {
		routePath = ""
	}
	id := requestid.FromContext(c)
	if id == "" {
		id = c.GetRespHeader(fiber.HeaderXRequestID)
	}
	fields := []zap.Field{
		zap.String("request_id", id),
		zap.String("method", c.Method()),
		zap.String("route", routePath),
		zap.Int("status", status),
		zap.Duration("latency", time.Since(start)),
	}
	level := zapcore.InfoLevel

	if status >= 400 {
		level = zapcore.WarnLevel
	}

	if status >= 500 {
		level = zapcore.ErrorLevel
	}

	if err != nil {
		fields = append(fields, zap.String("error_type", fmt.Sprintf("%T", err)))
		fields = append(fields, logger.FailureFields(err)...)

		if apperrors.ServerFailure(err) {
			level = zapcore.ErrorLevel
		}
	}

	if recovered, ok := c.Locals(requestPanicKey{}).(requestPanic); ok {
		fields = append(fields, zap.String("panic_type", recovered.kind), zap.Strings("stack", recovered.stack))
	}

	if record := logger.L.Check(level, "request completed"); record != nil {
		record.Write(fields...)
	}

	return nil
}
