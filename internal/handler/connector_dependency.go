package handler

import (
	"errors"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"github.com/gofiber/fiber/v3"
)

// addConnectorDependency 仅在管理员失败的情况下暴露明确的配置参考
func addConnectorDependency(c fiber.Ctx, body fiber.Map, err error) {
	var dependency *apperrors.ConnectorDependencyError
	if !errors.As(err, &dependency) || (c.Route().Path != "/api/v1/admin/connectors/:id" &&
		c.Route().Path != "/api/v1/admin/platforms/:id") {
		return
	}

	body["error_key"] = "connector_dependency"
	body["data"] = fiber.Map{"dependency": fiber.Map{
		"source": dependency.Source, "resource_id": dependency.ResourceID, "field": dependency.Field,
	}}
}
