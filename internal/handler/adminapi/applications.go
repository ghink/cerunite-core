package adminapi

import (
	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/service/admin"
	"github.com/gofiber/fiber/v3"
)

// CreateClient 通过浏览器控制台绑定并创建已注册的应用
func CreateClient(c fiber.Ctx) error {
	input, err := admin.DecodeApplicationInput(c.Body())
	if err != nil {
		return err
	}
	return createClient(c, input)
}

// MachineCreateClient 使用管理凭据绑定并创建已注册的应用
func MachineCreateClient(c fiber.Ctx) error {
	input, err := admin.DecodeMachineApplicationInput(c.Body(), false)
	if err != nil {
		return err
	}
	return createClient(c, input)
}

// createClient 渲染已提交的应用程序及其一次性密钥
func createClient(c fiber.Ctx, input admin.ApplicationInput) error {
	created, err := admin.CreateApplication(c.Context(), database.ForContext(c.Context()), authority(c), input, config.Get().Development)
	if err != nil {
		return failure(c, err)
	}
	return c.JSON(created)
}

// UpdateClient 应用来自浏览器控制台的设置
func UpdateClient(c fiber.Ctx) error {
	input, err := admin.DecodeApplicationInput(c.Body())
	if err != nil {
		return err
	}
	return updateClient(c, input)
}

// MachineUpdateClient 将管理凭据应用允许的应用设置
func MachineUpdateClient(c fiber.Ctx) error {
	input, err := admin.DecodeMachineApplicationInput(c.Body(), true)
	if err != nil {
		return err
	}
	return updateClient(c, input)
}

// updateClient 在更新提交后渲染结果应用程序
func updateClient(c fiber.Ctx, input admin.ApplicationInput) error {
	updated, err := admin.UpdateApplication(c.Context(), database.ForContext(c.Context()), authority(c), c.Params("id"), input, config.Get().Development)
	if err != nil {
		return failure(c, err)
	}
	return c.JSON(updated)
}

// RotateClientSecret 颁发下一个机密应用密钥
func RotateClientSecret(c fiber.Ctx) error {
	secret, err := admin.RotateApplicationSecret(c.Context(), database.ForContext(c.Context()), authority(c), c.Params("id"))
	if err != nil {
		return failure(c, err)
	}
	return c.JSON(fiber.Map{"client_secret": secret})
}

// DeleteClient 使用当前的操作权限移除一个应用
func DeleteClient(c fiber.Ctx) error {
	return ok(c, admin.DeleteApplication(c.Context(), database.ForContext(c.Context()), authority(c), c.Params("id")))
}
