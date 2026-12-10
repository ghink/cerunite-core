package testutil

import (
	"github.com/gofiber/fiber/v3"

	"git.ghink.net/ghink/cerunite-core/internal/transport/httpfault"
)

// App 创建具有生产失败分类的隔离 HTTP 应用
func App() *fiber.App {
	return fiber.New(fiber.Config{ErrorHandler: testErrorHandler})
}

// testErrorHandler 在不暴露上游消息的情况下，生成稳定的分类信息
func testErrorHandler(c fiber.Ctx, err error) error {
	failure := httpfault.Describe(err)
	message := failure.Fallback
	if failure.Fault != nil {
		message = failure.Fault.Error()
	}
	if message == "" {
		message = "internal server error"
	}
	return c.Status(failure.Status).JSON(fiber.Map{"error": message})
}
