package adminapi

import (
	"strconv"

	"git.ghink.net/ghink/cerunite-core/internal/handler/pagehttp"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/admin"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httprequest"
	"github.com/gofiber/fiber/v3"
)

// TestWebhook 为配置的 Webhook 排队测试投递
func TestWebhook(c fiber.Ctx) error {
	return queued(c, admin.QueueTestWebhook(c.Context(), database.ForContext(c.Context()), authority(c), c.Params("id")))
}

// Deliveries 绑定投递页面和可选的状态过滤器
func Deliveries(c fiber.Ctx) error {
	page, err := pagehttp.Request(c, 50)
	if err != nil {
		return err
	}
	items, total, err := admin.ListDeliveries(c.Context(), database.ForContext(c.Context()), page, c.Query("endpoint_id"), c.Query("state"))
	if err != nil {
		return err
	}
	return c.JSON(pagehttp.Envelope(page, items, total))
}

// RetryDelivery 将选定的失败投递任务进行排队，以便进行再次尝试
func RetryDelivery(c fiber.Ctx) error {
	id, err := strconv.ParseInt(c.Params("id"), 10, 64)
	if err != nil {
		return apperrors.ErrResourceNotFound
	}
	return queued(c, admin.RetryDelivery(c.Context(), database.ForContext(c.Context()), authority(c), id))
}

// TestNotification 将测试邮件排队发送给当前管理员
func TestNotification(c fiber.Ctx) error {
	id, err := testConnector(c)
	if err != nil {
		return err
	}
	return queued(c, admin.QueueTestEmail(c.Context(), database.ForContext(c.Context()), authority(c), id))
}

// TestSMSNotification 向当前管理员排队发送测试短信
func TestSMSNotification(c fiber.Ctx) error {
	id, err := testConnector(c)
	if err != nil {
		return err
	}
	return queued(c, admin.QueueTestSMS(c.Context(), database.ForContext(c.Context()), authority(c), id))
}

// testConnector 绑定可选的明确连接器以进行投递测试
func testConnector(c fiber.Ctx) (string, error) {
	var input struct {
		ConnectorID string `json:"connector_id"`
	}
	if len(c.Body()) != 0 {
		if err := httprequest.JSONBody(c, &input); err != nil {
			return "", apperrors.WithContext(apperrors.WithCause(apperrors.ErrMessageRoutesInvalid, err), "admin.test_delivery.bind")
		}
	}
	return input.ConnectorID, nil
}

// SigningKeys 返回当前公共签名密钥信息
func SigningKeys(c fiber.Ctx) error { return c.JSON(admin.SigningKeys()) }

// ReloadSigningKeys 授权签名密钥重新加载，并呈现当前密钥
func ReloadSigningKeys(c fiber.Ctx) error {
	keys, err := admin.ReloadSigningKeys(c.Context(), database.ForContext(c.Context()), authority(c))
	if err != nil {
		return err
	}
	return c.JSON(keys)
}
