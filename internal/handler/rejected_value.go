package handler

import (
	"errors"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"github.com/gofiber/fiber/v3"
)

// addRejectedValue 为管理员连接器路由上被拒绝的非秘密连接器字段命名
func addRejectedValue(c fiber.Ctx, body fiber.Map, err error) {
	var rejected *apperrors.RejectedValueError

	if !errors.As(err, &rejected) || !apperrors.ClientFailure(err) || !connectorMutation(c) {
		return
	}

	body["error_key"] = "rejected_value"
	body["data"] = fiber.Map{"rejected": fiber.Map{"field": rejected.Field, "value": rejected.Value}}
}

// connectorMutation 标识已注册的连接器和平台写入边界
func connectorMutation(c fiber.Ctx) bool {
	if c.Method() != "POST" && c.Method() != "PATCH" {
		return false
	}

	switch c.Route().Path {
	case "/api/v1/admin/connectors", "/api/v1/admin/connectors/:id", "/api/v1/admin/platforms", "/api/v1/admin/platforms/:id":
		return true
	default:
		return false
	}
}
