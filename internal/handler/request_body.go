package handler

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/handler/managementapi"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httprequest"
	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/utils/v2"
	"github.com/valyala/fasthttp"
)

// avatarBodyLimit 这是二进制头像上传的字节上限
const avatarBodyLimit = 5 * 1024 * 1024

// bodyLimit 为某个端点选择协议和解码后的主体限制
func (policy routePolicy) bodyLimit() int {
	if policy.avatarBytes {
		return avatarBodyLimit
	}
	if policy.templateSettings {
		return httprequest.TemplateSettingsLimit
	}
	if policy.errors == machineOAuthErrorFormat {
		return managementapi.ProtocolBodyLimit
	}
	return httprequest.JSONBodyLimit
}

// limitRequestBody 在调用业务处理程序之前，先允许一个有限制的、已解码的请求
func limitRequestBody(c fiber.Ctx) error {
	request := c.Request()
	limit := policyForRequest(c).bodyLimit()
	if len(request.Body()) > limit {
		return apperrors.WithContext(apperrors.ErrRequestTooLarge, "http.request.body")
	}
	if encodings := request.Header.PeekAll(fiber.HeaderContentEncoding); len(encodings) > 0 {
		if err := decodeRequestBody(request, string(bytes.Join(encodings, []byte{','})), limit); err != nil {
			return apperrors.WithContext(err, "http.request.body")
		}
	}
	return c.Next()
}

// decodeRequestBody 按照路由的字节限制，以相反的顺序移除内容编码
func decodeRequestBody(request *fasthttp.Request, encoding string, limit int) error {
	encodings := strings.Split(encoding, ",")
	for _, encoding := range slices.Backward(encodings) {
		coding := strings.ToLower(strings.TrimSpace(encoding))
		switch coding {
		case "", "identity":
			continue
		case "x-gzip":
			coding = "gzip"
		case "brotli":
			coding = "br"
		}

		request.Header.SetContentEncoding(coding)
		body, err := request.BodyUncompressedWithLimit(limit)
		if err != nil {
			return requestDecodingFailure(err)
		}
		request.SetBodyRaw(body)
	}

	// 将解码后的表示形式发布给每一个下游读取器
	request.Header.Del(fiber.HeaderContentEncoding)
	request.Header.SetContentLength(len(request.Body()))
	return nil
}

// requestDecodingFailure 对传输层边界的内容解码器失败进行分类
func requestDecodingFailure(err error) error {
	fault := apperrors.ErrRequestInvalid
	switch {
	case errors.Is(err, fasthttp.ErrBodyTooLarge):
		fault = apperrors.ErrRequestTooLarge
	case errors.Is(err, fasthttp.ErrContentEncodingUnsupported):
		fault = apperrors.ErrMediaTypeUnsupported
	}
	return apperrors.WithCause(fault, err)
}

// headerBodyLimit 在读取固定长度或分块体之前配置 fasthttp
func headerBodyLimit(header *fasthttp.RequestHeader) fasthttp.RequestConfig {
	uri := fasthttp.AcquireURI()
	defer fasthttp.ReleaseURI(uri)
	if err := uri.Parse(header.Host(), header.RequestURI()); err != nil {
		return fasthttp.RequestConfig{MaxRequestBodySize: httprequest.JSONBodyLimit}
	}
	return fasthttp.RequestConfig{
		MaxRequestBodySize: classifyRoute(string(header.Method()), string(uri.PathOriginal())).bodyLimit(),
	}
}

// installRequestBodyLimits 在监听器边界处强制执行端点字节上限
func installRequestBodyLimits(app *fiber.App, accountOrigin string) {
	server := app.Server()
	server.HeaderReceived = headerBodyLimit
	original := server.ErrorHandler
	server.ErrorHandler = func(raw *fasthttp.RequestCtx, err error) {
		if !errors.Is(err, fasthttp.ErrBodyTooLarge) {
			original(raw, err)
			return
		}
		c := app.AcquireCtx(raw)
		defer app.ReleaseCtx(c)
		renderOversizedBody(c, accountOrigin)
	}
}

// renderOversizedBody 在路由器运行之前，检测并记录身体限制失败
func renderOversizedBody(c fiber.Ctx, accountOrigin string) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(bindRuntime(c.Context(), c.App()), requestWorkLimit)
	defer cancel()
	c.SetContext(bindRoutePolicy(ctx, c))
	c.Set(fiber.HeaderXRequestID, utils.UUIDv4())

	// 浏览器 API 的超限响应也要带正确的跨域头，让账号站能读取错误
	if withinRouteGroup(c.Path(), browserAPIPath) || c.Path() == browserAPIPath {
		c.Vary(fiber.HeaderOrigin)
		if accountOrigin != "" && c.Get(fiber.HeaderOrigin) == accountOrigin {
			c.Set(fiber.HeaderAccessControlAllowOrigin, accountOrigin)
			c.Set(fiber.HeaderAccessControlAllowCredentials, "true")
			c.Set(fiber.HeaderAccessControlExposeHeaders, fiber.HeaderRetryAfter)
		}
	}
	err := apperrors.WithContext(apperrors.ErrRequestTooLarge, "http.request.body")
	if renderErr := renderError(c, err); renderErr != nil {
		_ = c.SendStatus(fiber.StatusInternalServerError)
		err = errors.Join(err, renderErr)
	}
	_ = logRequestResult(c, start, err)
}
