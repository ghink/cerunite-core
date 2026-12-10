package platformauth

import (
	"net/http"
	"net/url"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"
	"github.com/gofiber/fiber/v3"
)

// WechatCallback 验证提供方的地址质询，或接收已签名的平台事件
func WechatCallback(c fiber.Ctx) error {
	ctx, engine := c.Context(), database.ForContext(c.Context())
	platforms, err := identity.CurrentPlatformWithEngine(ctx, engine, "wechat")
	if err != nil {
		return err
	}
	component := platforms.Wechat
	if component == nil {
		return apperrors.ErrResourceNotFound
	}

	allowed, err := cache.Allow(ctx, "wechat-callback-ip", c.IP(), 300, time.Minute)
	if err != nil {
		return err
	}
	if !allowed {
		return apperrors.ErrRequestRateLimited
	}

	// 解析微信回调参数，按请求方法分别处理地址验证和事件通知
	query, err := url.ParseQuery(string(c.Request().URI().QueryString()))
	if err != nil {
		return apperrors.ErrRequestInvalid
	}
	c.Set("Cache-Control", "no-store")
	c.Set("Content-Type", "text/plain; charset=utf-8")

	if c.Method() == http.MethodGet {
		return verifyWechatAddress(c, component, query)
	}
	event, err := component.VerifyEvent(query, c.Body(), time.Now())
	if err != nil {
		return apperrors.ErrRequestInvalid
	}
	if err := component.StoreVerifiedEvent(ctx, engine.DB().DB, event, c.IP()); err != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrServiceUnavailable, err), "platform.wechat.event.store")
	}
	return c.SendString("success")
}

// verifyWechatAddress 将验证后的明文质询返回给提供方
func verifyWechatAddress(c fiber.Ctx, component *identity.WechatComponent, query url.Values) error {
	echo, err := component.VerifyCallbackURL(query, time.Now())
	if err != nil {
		return apperrors.ErrRequestInvalid
	}
	return c.SendString(echo)
}
