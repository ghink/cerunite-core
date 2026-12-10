// Package personalapi 绑定个人访问令牌的 HTTP 端点
package personalapi

import (
	"errors"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/handler/pagehttp"
	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/infra/geolocation"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/personal"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httprequest"
	"github.com/gofiber/fiber/v3"
)

// Boundary 验证传输层，并限制未认证的个人 API 流量
func Boundary(c fiber.Ctx) error {
	if c.Get("Origin") != "" || c.Get("Cookie") != "" {
		return apperrors.WithContext(apperrors.ErrAccessForbidden, "personal.boundary")
	}
	if len(c.Body()) != 0 {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "personal.boundary")
	}
	const window = time.Minute
	if allowed, err := cache.Allow(c.Context(), "personal-ip", c.IP(), 120, window); err != nil {
		return err
	} else if !allowed {
		return apperrors.WithRetryAfter(apperrors.ErrRequestRateLimited, window)
	}
	return c.Next()
}

// bearerRequest 绑定携带者的密钥和经过验证的源地址
func bearerRequest(c fiber.Ctx) personal.Request {
	value, _ := httprequest.AuthorisationValue(c.Get("Authorization"), "Bearer")
	return personal.Request{Bearer: value, Address: c.IP()}
}

// respond 执行个人操作或对其持有者进行质询
func respond(c fiber.Ctx, result personal.Result, err error) error {
	if result.Credential.ID != "" {
		c.SetContext(repository.WithAuditCredential(c.Context(), result.Credential))
	}
	if errors.Is(err, apperrors.ErrAuthenticationRequired) {
		c.Set("WWW-Authenticate", `Bearer realm="personal"`)
	}
	if err != nil {
		return err
	}
	if page, ok := result.Data.(model.PageResult); ok {
		return c.JSON(pagehttp.Envelope(page.Page, page.Items, page.Total))
	}
	return c.JSON(result.Data)
}

// noQuery 拒绝个人令牌操作的查询参数
func noQuery(c fiber.Ctx) error {
	if len(c.Request().URI().QueryString()) > 0 {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "personal.no_query")
	}
	return nil
}

// page 绑定唯一支持的集合查询参数
func page(c fiber.Ctx) (model.Page, error) {
	if !httprequest.QueryKeys(c, "page") {
		return model.Page{}, apperrors.WithContext(apperrors.ErrRequestInvalid, "personal.page")
	}
	return pagehttp.Request(c, 50)
}

// Me 使个人携带的个人资料获得授权
func Me(c fiber.Ctx) error {
	if err := noQuery(c); err != nil {
		return err
	}
	result, err := personal.ReadProfile(c.Context(), database.ForContext(c.Context()), bearerRequest(c))
	return respond(c, result, err)
}

// Sessions 渲染个人账号登录会话的单个页面
func Sessions(c fiber.Ctx) error {
	p, err := page(c)
	if err != nil {
		return err
	}
	result, err := personal.ReadSessions(c.Context(), database.ForContext(c.Context()), bearerRequest(c), p, geolocation.Default.Lookup)
	return respond(c, result, err)
}

// RevokeSession 撤销路由中标识的已拥有的会话
func RevokeSession(c fiber.Ctx) error {
	if err := noQuery(c); err != nil {
		return err
	}
	result, err := personal.EndSession(c.Context(), database.ForContext(c.Context()), bearerRequest(c), c.Params("id"))
	return respond(c, result, err)
}

// Apps 显示个人令牌账号的一页授权同意信息
func Apps(c fiber.Ctx) error {
	p, err := page(c)
	if err != nil {
		return err
	}
	result, err := personal.ListApps(c.Context(), database.ForContext(c.Context()), bearerRequest(c), p)
	return respond(c, result, err)
}

// RevokeApp 撤销该个人账号所拥有的路由应用授权同意
func RevokeApp(c fiber.Ctx) error {
	if err := noQuery(c); err != nil {
		return err
	}
	result, err := personal.EndAppConsent(c.Context(), database.ForContext(c.Context()), bearerRequest(c), c.Params("id"))
	return respond(c, result, err)
}
