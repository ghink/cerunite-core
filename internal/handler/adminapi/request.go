// Package adminapi 将控制台和机器管理操作绑定到 HTTP
package adminapi

import (
	"net/url"

	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"

	"git.ghink.net/ghink/cerunite-core/internal/handler/managementapi"
	"git.ghink.net/ghink/cerunite-core/internal/service/admin"
	"git.ghink.net/ghink/cerunite-core/internal/service/management"
	"github.com/gofiber/fiber/v3"
)

// authority 捕获受信任的浏览器权限和审计元数据
func authority(c fiber.Ctx) admin.OperationAuthority {
	return admin.OperationAuthority{Browser: browsertransport.AdministratorAuthority(c), Address: c.IP()}
}

// query 复制请求查询，同时保留重复的值
func query(c fiber.Ctx) url.Values {
	values := url.Values{}
	for name, value := range c.Request().URI().QueryArgs().All() {
		values.Add(string(name), string(value))
	}
	return values
}

// failure 携带被拒绝的管理凭据的机器承载质询
func failure(c fiber.Ctx, err error) error {
	if management.PrincipalFromContext(c.Context()) != nil {
		return managementapi.BearerFailure(c, err)
	}
	return err
}

// ok 返回已确认的承诺的写操作确认
func ok(c fiber.Ctx, err error) error {
	if err != nil {
		return failure(c, err)
	}
	return c.JSON(fiber.Map{"ok": true})
}
