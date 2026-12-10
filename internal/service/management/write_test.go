package management_test

import (
	"errors"
	"net/http/httptest"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/handler/managementapi"
	"git.ghink.net/ghink/cerunite-core/internal/service/management"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	"github.com/gofiber/fiber/v3"
)

// TestWriteRejectsInvalidCapability 验证一个无效的声明在处理器之前阻止请求
func TestWriteRejectsInvalidCapability(t *testing.T) {
	app := fiber.New(fiber.Config{ErrorHandler: renderWriteTestError})
	app.Post("/empty", managementapi.Write(0), unexpectedWrite)
	app.Post("/unknown", managementapi.Write(management.WriteCapability(255)), unexpectedWrite)

	for _, path := range []string{"/empty", "/unknown"} {
		response, err := app.Test(httptest.NewRequest("POST", path, nil))
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != fiber.StatusInternalServerError {
			t.Errorf("%s returned status %d", path, response.StatusCode)
		}
	}
}

// TestWriteRejectsUndeclaredMutation 验证无保护的处理程序无法访问凭据锁
func TestWriteRejectsUndeclaredMutation(t *testing.T) {
	app := fiber.New(fiber.Config{ErrorHandler: renderWriteTestError})
	app.Post("/", undeclaredWrite)
	response, err := app.Test(httptest.NewRequest("POST", "/", nil))
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != fiber.StatusForbidden {
		t.Errorf("undeclared mutation returned status %d", response.StatusCode)
	}
}

// unexpectedWrite 报告称，路由已将控制权传递给了一个本应被阻止的处理器
func unexpectedWrite(c fiber.Ctx) error {
	return c.SendStatus(fiber.StatusNoContent)
}

// undeclaredWrite 在请求声明的能力范围之外尝试进行写操作
func undeclaredWrite(c fiber.Ctx) error {
	return management.AuthoriseWriteContext(c.Context(), nil)
}

// renderWriteTestError 区分应用错误和意外处理程序故障
func renderWriteTestError(c fiber.Ctx, err error) error {
	switch {
	case errors.Is(err, apperrors.ErrInternal):
		return c.SendStatus(fiber.StatusInternalServerError)
	case errors.Is(err, apperrors.ErrAccessForbidden):
		return c.SendStatus(fiber.StatusForbidden)
	default:
		return c.SendStatus(fiber.StatusBadRequest)
	}
}
