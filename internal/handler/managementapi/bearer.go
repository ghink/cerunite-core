package managementapi

import (
	"errors"
	"slices"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/management"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httprequest"
	"github.com/gofiber/fiber/v3"
)

// Boundary 验证管理请求的来源、内容类型以及限流情况
func Boundary(c fiber.Ctx) error {
	if c.Get("Cookie") != "" || c.Get("Origin") != "" {
		return apperrors.WithContext(apperrors.ErrAccessForbidden, "management.boundary")
	}
	const window = time.Minute
	if allowed, err := cache.Allow(c.Context(), "management-api-ip", c.IP(), 240, window); err != nil {
		return err
	} else if !allowed {
		return apperrors.WithRetryAfter(apperrors.ErrRequestRateLimited, window)
	}
	if len(c.Body()) != 0 && !httprequest.JSONContentType(c) {
		return apperrors.ErrMediaTypeUnsupported
	}
	return c.Next()
}

// resolveBearer 绑定携带的凭据并发布其验证后的归属信息
func resolveBearer(c fiber.Ctx, parameters []string) error {
	if c.Method() != fiber.MethodGet {
		parameters = nil
	}
	if !httprequest.QueryKeys(c, parameters...) {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "management.resolve")
	}
	token, found := httprequest.AuthorisationValue(c.Get("Authorization"), "Bearer")
	if !found {
		return BearerFailure(c, apperrors.ErrAuthenticationRequired)
	}
	principal, err := management.ResolveBearer(c.Context(), database.ForContext(c.Context()), token)
	if err != nil {
		return BearerFailure(c, err)
	}
	c.SetContext(management.WithPrincipal(c.Context(), principal))
	return nil
}

// BearerFailure 为缺失或无效的持有者设置管理质询
func BearerFailure(c fiber.Ctx, err error) error {
	if errors.Is(err, apperrors.ErrAuthenticationRequired) {
		c.Set("WWW-Authenticate", `Bearer realm="management"`)
	}
	return err
}

// Read 授权并审计无查询参数的管理读取操作
func Read(c fiber.Ctx) error { return read(c, nil) }

// ReadWithQuery 授权一个管理集合及其声明的查询参数
func ReadWithQuery(parameters ...string) fiber.Handler {
	allowed := slices.Clone(parameters)
	return func(c fiber.Ctx) error { return read(c, allowed) }
}

// read 验证请求并审计已完成的管理读取操作
func read(c fiber.Ctx, parameters []string) error {
	if err := resolveBearer(c, parameters); err != nil {
		return err
	}
	if err := c.Next(); err != nil {
		return err
	}
	return BearerFailure(c, management.AuditRead(c.Context(), database.ForContext(c.Context()), c.IP()))
}

// Write 绑定路由能力并要求其事务性使用
func Write(capability management.WriteCapability) fiber.Handler {
	return func(c fiber.Ctx) error {
		ctx, err := management.DeclareWrite(c.Context(), capability)
		if err != nil {
			return err
		}
		c.SetContext(ctx)
		if err := resolveBearer(c, nil); err != nil {
			return err
		}
		if err := c.Next(); err != nil {
			return err
		}
		return management.VerifyWrite(c.Context())
	}
}
