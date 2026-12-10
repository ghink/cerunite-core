package admin

import (
	"git.ghink.net/ghink/cerunite-core/internal/handler/managementapi"
	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"

	"git.ghink.net/ghink/cerunite-core/internal/service/management"
	"github.com/gofiber/fiber/v3"
)

// fixtureCreateClient 创建已注册的应用
func fixtureCreateClient(c fiber.Ctx) error {
	var req ApplicationInput
	if err := decodeConfiguration(c.Body(), &req); err != nil {
		return err
	}
	return sendCreatedApplication(c, req)
}

// sendCreatedApplication 创建注册并渲染生成的应用程序
func sendCreatedApplication(c fiber.Ctx, req ApplicationInput) error {
	created, err := CreateApplication(c.Context(), database.E, applicationAuthority(c), req, config.Get().Development)
	if err != nil {
		return applicationFailure(c, err)
	}
	return c.JSON(created)
}

// fixtureUpdateClient 更新已注册应用的设置
func fixtureUpdateClient(c fiber.Ctx) error {
	var req ApplicationInput
	if err := decodeConfiguration(c.Body(), &req); err != nil {
		return err
	}
	return sendUpdatedApplication(c, req)
}

// sendUpdatedApplication 执行注册变更并呈现更新后的应用
func sendUpdatedApplication(c fiber.Ctx, req ApplicationInput) error {
	updated, err := UpdateApplication(c.Context(), database.E, applicationAuthority(c), c.Params("id"), req, config.Get().Development)
	if err != nil {
		return applicationFailure(c, err)
	}
	return c.JSON(updated)
}

// fixtureRotateSecret 替换应用的客户端密钥
func fixtureRotateSecret(c fiber.Ctx) error {
	secret, err := RotateApplicationSecret(c.Context(), database.E, applicationAuthority(c), c.Params("id"))
	if err != nil {
		return applicationFailure(c, err)
	}
	return c.JSON(fiber.Map{"client_secret": secret})
}

// fixtureDeleteClient 删除一个应用并撤销其授权
func fixtureDeleteClient(c fiber.Ctx) error {
	if err := DeleteApplication(c.Context(), database.E, applicationAuthority(c), c.Params("id")); err != nil {
		return applicationFailure(c, err)
	}
	return c.JSON(fiber.Map{"ok": true})
}

// applicationAuthority 绑定当前传输适配器中的浏览器事务输入
func applicationAuthority(c fiber.Ctx) OperationAuthority {
	return OperationAuthority{Browser: browsertransport.AdministratorAuthority(c), Address: c.IP()}
}

// applicationFailure 在管理凭据出现故障时，保留持有者的质询信息
func applicationFailure(c fiber.Ctx, err error) error {
	if management.PrincipalFromContext(c.Context()) != nil {
		return managementapi.BearerFailure(c, err)
	}
	return err
}
