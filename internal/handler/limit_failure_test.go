package handler

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/logger"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"github.com/gofiber/fiber/v3"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// TestAccountLimiterBoundaryPreservesFailure 验证不同的 HTTP 结果和一条经过清理的日志记录
func TestAccountLimiterBoundaryPreservesFailure(t *testing.T) {
	oldCache, oldLogger := cache.R, logger.L
	t.Cleanup(func() { cache.R, logger.L = oldCache, oldLogger })
	if err := security.Init(base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901")), 1); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		count  int64
		cause  error
		status int
	}{{"allowed", 1, nil, 200}, {"limited", 241, nil, 429}, {"unavailable", 0, context.DeadlineExceeded, 503}} {
		t.Run(tc.name, func(t *testing.T) {
			cache.R = testutil.RateLimitRedis(t, tc.count, tc.cause)

			core, records := observer.New(zapcore.DebugLevel)
			logger.L = zap.New(core)
			var failure error
			app := fiber.New(fiber.Config{ErrorHandler: func(c fiber.Ctx, err error) error {
				failure = err
				return renderError(c, err)
			}})

			// 在真实请求记录器之后执行账号限制器
			app.Use(requestLog, accountAPI)
			app.Get("/api/v1/check", func(c fiber.Ctx) error { return c.JSON(fiber.Map{"ok": true}) })
			req := httptest.NewRequest("GET", "/api/v1/check?token=private", nil)
			req.Header.Set("Origin", config.Get().URLs.Account)
			req.Header.Set("X-Cerunite-Client", "web")
			req.Header.Set("Authorization", "Bearer private")
			response, err := app.Test(req)

			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err != nil {
				t.Fatal(err)
			}
			if response.StatusCode != tc.status || records.Len() != 1 {
				t.Fatal("limiter result was not mapped and logged once", response.StatusCode, records.Len())
			}
			if tc.status == 503 && response.Header.Get("Retry-After") != "3" {
				t.Fatal("unavailable dependency lost its retry delay")
			}
			if tc.status == 429 && response.Header.Get("Retry-After") != "60" {
				t.Fatal("rate limit lost its retry delay")
			}

			if tc.cause != nil && (!errors.Is(failure, tc.cause) || !errors.Is(failure, apperrors.ErrCacheUnavailable)) {
				t.Fatal("HTTP boundary lost the limiter failure chain", failure)
			}
			if strings.Contains(string(body), "deadline") || strings.Contains(string(body), "private") {
				t.Fatal("HTTP response exposed upstream details")
			}
			for _, field := range records.All()[0].Context {
				if strings.Contains(field.String, "private") || strings.Contains(field.String, "deadline") {
					t.Fatal("request log exposed credentials or upstream details")
				}
			}
		})
	}
}

// TestAccountAPIParsesMediaTypes 验证参数化的上传操作，并保持其他 JSON 数据不变
func TestAccountAPIParsesMediaTypes(t *testing.T) {
	oldCache := cache.R
	t.Cleanup(func() { cache.R = oldCache })
	cache.R = testutil.RateLimitRedis(t, 1, nil)
	if err := security.Init(base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901")), 1); err != nil {
		t.Fatal(err)
	}

	// 将浏览器响应与不同的内容类型和状态代码进行注册
	app := fiber.New(fiber.Config{ErrorHandler: renderError})
	app.Use(requestLog, accountAPI)
	app.Post("/api/v1/account/avatar", func(c fiber.Ctx) error { return c.JSON(fiber.Map{"ok": true}) })
	app.Post("/api/v1/created", func(c fiber.Ctx) error {
		return c.Status(fiber.StatusCreated).JSON(fiber.Map{"ok": true})
	})
	app.Get("/api/v1/patch", func(c fiber.Ctx) error {
		c.Set("Content-Type", "application/json-patch+json")
		return c.SendString("[]")
	})

	// 验证统一的成功响应保留 HTTP 状态码，补丁媒体类型可直接返回
	for _, tc := range []struct {
		method, path, contentType, input, body string
		status                                 int
	}{
		{"POST", "/api/v1/account/avatar", "Application/Octet-Stream; charset=binary", "fixture", `"data":{"ok":true}`, 200},
		{"GET", "/api/v1/patch", "", "", "[]", 200},
		{"POST", "/api/v1/created", "", "", `"code":201`, 201},
	} {
		request := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.input))
		request.Header.Set("Origin", config.Get().URLs.Account)
		request.Header.Set("X-Cerunite-Client", "web")
		request.Header.Set("Content-Type", tc.contentType)

		response, err := app.Test(request)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if err != nil || response.StatusCode != tc.status || !strings.Contains(string(raw), tc.body) ||
			tc.method == "GET" && response.Header.Get("Content-Type") != "application/json-patch+json" {
			t.Fatal("unexpected media type handling", tc.path, response.StatusCode, string(raw), err)
		}
	}
}
