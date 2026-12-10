package handler

import (
	"errors"

	"github.com/gofiber/fiber/v3"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httpfault"
)

// addFieldValidation 仅在配置变更路由时显式暴露模式错误
func addFieldValidation(c fiber.Ctx, body fiber.Map, err error) {
	var detail *apperrors.FieldValidationError
	status, _, known := httpfault.Classify(err)

	if !known || status < 400 || status >= 500 || !errors.As(err, &detail) || !configurationMutation(c) {
		return
	}

	validation := fiber.Map{"field": detail.Field}

	if detail.Minimum != nil && detail.Maximum != nil {
		validation["minimum"], validation["maximum"] = *detail.Minimum, *detail.Maximum
		validation["unit"] = detail.Unit
	}

	body["error_key"] = "field_validation"
	body["data"] = fiber.Map{"validation": validation}
}

// configurationMutation 指定已注册的应用程序和实例设置写入边界
func configurationMutation(c fiber.Ctx) bool {
	if c.Method() != "POST" && c.Method() != "PATCH" {
		return false
	}

	switch c.Route().Path {
	case "/api/v1/admin/clients", "/api/v1/admin/clients/:id", "/api/v1/admin/settings",
		"/management/v1/clients", "/management/v1/clients/:id":
		return true
	default:
		return false
	}
}
