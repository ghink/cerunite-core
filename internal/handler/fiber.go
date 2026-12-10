package handler

import (
	stdjson "encoding/json"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/cors"
	"go.gh.ink/json"

	"git.ghink.net/ghink/cerunite-core/internal/handler/middleware"
	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n/content"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httpfault"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httprequest"
	"git.ghink.net/ghink/cerunite-core/internal/transport/oauthfault"
)

// requestHeaderLimit 限制一个请求行和接受的标头
const requestHeaderLimit = 16 * 1024

// applicationConfig 返回配置代理服务器的 HTTP 服务器设置
func applicationConfig(cfg *config.Config) fiber.Config {
	return fiber.Config{
		AppName:                      "Cerunite 壹枢",
		JSONEncoder:                  json.Marshal,
		JSONDecoder:                  json.Unmarshal,
		BodyLimit:                    avatarBodyLimit,
		DisablePreParseMultipartForm: true,
		ReadTimeout:                  10 * time.Second,
		WriteTimeout:                 30 * time.Second,
		IdleTimeout:                  60 * time.Second,
		ReadBufferSize:               requestHeaderLimit,
		Immutable:                    true,
		CaseSensitive:                true,
		ProxyHeader:                  "X-Forwarded-For",
		EnableIPValidation:           true,
		TrustProxy:                   true,
		TrustProxyConfig:             fiber.TrustProxyConfig{Proxies: cfg.Server.TrustedProxies},
		ErrorHandler:                 renderError,
	}
}

// New 创建已配置的账号和 HTTP 应用程序协议
func New(cfg *config.Config, runtime Runtime) *fiber.App {
	app := fiber.New(applicationConfig(cfg))
	app.State().Set(runtimeKey, runtime)
	mount(app, cfg.URLs.Account)
	installRequestBodyLimits(app, cfg.URLs.Account)
	return app
}

// mount 按照请求传递的顺序，注册请求边界、健康检查、共享中间件以及每个路由
func mount(app *fiber.App, accountOrigin string) {
	registerRequestBoundary(app)
	// 独立于密码学和 Redis 准备状态，独立检测流程的活性
	app.Get("/healthz", securityHeaders, healthCheck)
	app.Use(securityHeaders)

	// 仅使用浏览器 API 即可处理同源账号之间的跨域请求
	app.Use(
		browserAPIPath,
		cors.New(
			cors.Config{
				AllowOrigins:     []string{accountOrigin},
				AllowCredentials: true,
				AllowMethods:     []string{"GET", "POST", "PATCH", "DELETE", "OPTIONS"},
				AllowHeaders:     []string{"Content-Type", "X-CSRF-Token", "X-Cerunite-Client", "Accept-Language"},
				ExposeHeaders:    []string{"Retry-After"},
				MaxAge:           600,
			},
		),
	)
	app.Use(requireCryptography)
	app.Use(negotiateLocale)
	app.Use(middleware.AuditContext)
	app.Use(limitRequestBody)
	app.Use(browserAPIPath, accountAPI)
	Register(app)
}

// healthCheck 报告称该过程能够处理请求
func healthCheck(c fiber.Ctx) error {
	return c.JSON(fiber.Map{"status": "ok"})
}

// securityHeaders 禁止内容嗅探、请求源披露、每个响应的缓存和框架操作
func securityHeaders(c fiber.Ctx) error {
	setSecurityHeaders(c)
	return c.Next()
}

// setSecurityHeaders 对正常和监听器失败应用常见的响应头信息
func setSecurityHeaders(c fiber.Ctx) {
	c.Set("X-Content-Type-Options", "nosniff")
	c.Set("Referrer-Policy", "no-referrer")
	c.Set("Cache-Control", "no-store")
	c.Set("X-Frame-Options", "DENY")
}

// requireCryptography 在应用程序能够使用不可用密钥之前，拒绝应用程序请求
func requireCryptography(c fiber.Ctx) error {
	if !security.Ready() {
		return apperrors.WithContext(apperrors.ErrSecurityNotInitialised, "http.security")
	}

	return c.Next()
}

// renderError 将应用程序的失败情况映射到本地化的 HTTP 或 OAuth 协议响应
func renderError(c fiber.Ctx, err error) error {
	setSecurityHeaders(c)
	failure := httpfault.Describe(err)
	if delay := httpfault.RetryAfter(err, failure.Status); delay != "" {
		c.Set(fiber.HeaderRetryAfter, delay)
	}

	// 使用所选协议边界的协议格式
	format := policyForRequest(c).errors
	if format == machineOAuthErrorFormat || format == issuerOAuthErrorFormat {
		return renderOAuthFailure(c, err, failure.Status, format)
	}

	locale := requestLocale(c)
	c.Set("Content-Language", locale)
	body := fiber.Map{"code": failure.Status, "msg": failureText(failure, locale, err), "error_code": failure.Code, "data": nil}
	key := interfaceErrorKey(err)

	if format == nativeErrorFormat {
		key = nativeErrorKey(err)
	}

	if key != "" {
		body["error_key"] = key
	}

	addConnectorDependency(c, body, err)
	addFieldValidation(c, body, err)
	addRejectedValue(c, body, err)
	return c.Status(failure.Status).JSON(body)
}

// renderOAuthFailure 在需要时记录 OAuth 错误并挑战管理凭据
func renderOAuthFailure(c fiber.Ctx, err error, status int, format errorFormat) error {
	c.Set("Cache-Control", "no-store")
	if format == issuerOAuthErrorFormat {
		c.Set(fiber.HeaderAccessControlAllowOrigin, "*")
		c.Set(fiber.HeaderAccessControlExposeHeaders, fiber.HeaderRetryAfter)
	}
	response := oauthfault.ForStatus(status)

	if apperrors.Known(err) {
		response = oauthfault.Describe(err)
	}

	if response.Status == 401 && format == machineOAuthErrorFormat {
		c.Set("WWW-Authenticate", `Basic realm="management"`)
	}

	return c.Status(response.Status).JSON(fiber.Map{"error": response.Code})
}

// requestLocale 选择协商的语言、请求偏好或缓存的默认实例
func requestLocale(c fiber.Ctx) string {
	if locale := i18n.Selected(c.Context()); locale != "" {
		return locale
	}
	locale := i18n.Negotiate(c.Get("Accept-Language"), "")
	if locale == "" {
		locale = policy.DefaultLocale(c.Context())
	}
	return i18n.Locale(c.Context(), locale)
}

// negotiateLocale 选择请求的界面语言
func negotiateLocale(c fiber.Ctx) error {
	locale := requestLocale(c)
	ctx := policy.WithRequestSnapshot(c.Context())
	c.SetContext(content.WithHeader(i18n.WithLocale(ctx, locale), c.Get("Accept-Language")))
	c.Set("Content-Language", locale)
	return c.Next()
}

// accountAPI 验证浏览器请求并封装成功的 JSON 响应
func accountAPI(c fiber.Ctx) error {
	cfg := config.Get()

	if c.Get("Origin") != cfg.URLs.Account {
		return apperrors.ErrOriginUntrusted
	}

	if c.Get("X-Cerunite-Client") != "web" {
		return apperrors.ErrClientHeaderRequired
	}

	avatarUpload := policyForRequest(c).avatarBytes

	if avatarUpload && !httprequest.MatchesMediaType(c.Get("Content-Type"), "application/octet-stream") {
		return apperrors.ErrImageContentTypeRequired
	}

	if !avatarUpload && len(c.Body()) > 0 && c.Method() != "GET" && c.Method() != "HEAD" && !httprequest.JSONContentType(c) {
		return apperrors.ErrJSONContentTypeRequired
	}

	const window = time.Minute
	if allowed, err := cache.Allow(c.Context(), "api-ip", c.IP(), 240, window); err != nil {
		return err
	} else if !allowed {
		return apperrors.WithRetryAfter(apperrors.ErrRequestRateLimited, window)
	}

	if e := c.Next(); e != nil {
		return e
	}
	// 在地址配额结束后，才处理账号 API 响应
	if httprequest.MatchesMediaType(c.GetRespHeader("Content-Type"), "application/json") {
		raw := append([]byte(nil), c.Response().Body()...)
		return c.JSON(struct {
			Code int                `json:"code"`
			Msg  string             `json:"msg"`
			Data stdjson.RawMessage `json:"data"`
		}{c.Response().StatusCode(), "success", raw})
	}

	return nil
}
