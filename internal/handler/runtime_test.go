package handler

import (
	"context"
	"database/sql/driver"
	"io"
	"net/http/httptest"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"github.com/gofiber/fiber/v3"
	"github.com/redis/go-redis/v9"
)

// TestRequestBoundarySeparatesAppRuntimes 验证两台服务器保持独立的存储机制
func TestRequestBoundarySeparatesAppRuntimes(t *testing.T) {
	first := runtimeFixture(t, "first")
	second := runtimeFixture(t, "second")
	for _, item := range []struct {
		app  *fiber.App
		want string
	}{{first, "first"}, {second, "second"}, {first, "first"}} {
		req := httptest.NewRequest("GET", "/storage", nil)
		response, err := item.app.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || response.StatusCode != 200 || string(raw) != item.want {
			t.Fatalf("runtime selected the wrong storage: status %d, response %q, error %v", response.StatusCode, raw, err)
		}
	}
}

// runtimeFixture 为生产请求边界配置一个独立的数据库和缓存
func runtimeFixture(t *testing.T, value string) *fiber.App {
	t.Helper()
	engine := testutil.SQLEngine(t, testutil.SQLFixture{
		Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
			return testutil.SQLRows([]string{"value"}, []driver.Value{value}), nil
		},
	})
	client := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1"})
	t.Cleanup(func() { _ = client.Close() })

	app := testutil.App()
	app.State().Set(runtimeKey, Runtime{Database: engine, Cache: cache.Store{Redis: client}})
	registerRequestBoundary(app)
	app.Get("/storage", func(c fiber.Ctx) error {
		ctx := c.Context()
		if cache.ForContext(ctx).Redis != client {
			t.Error("runtime selected another cache")
		}
		var result string
		if err := database.ForContext(ctx).DB().QueryRowContext(ctx, "SELECT value").Scan(&result); err != nil {
			return err
		}
		return c.SendString(result)
	})
	return app
}
