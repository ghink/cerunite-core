package auth_test

import (
	"context"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/handler/browserauth"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httpfault"

	"github.com/gofiber/fiber/v3"
	"github.com/lib/pq"
	"go.gh.ink/toolbox/data"
)

// TestSourcePreservesStorageFailures 验证源代码是否过期、基础设施是否出现故障以及浏览器绑定是否有效
func TestSourcePreservesStorageFailures(t *testing.T) {
	upstream := &pq.Error{Code: "08006", Message: "private database diagnostics"}

	// 使用当前的依赖关系分类进行浏览器源代码查找练习
	for _, tc := range []struct {
		name    string
		device  bool
		dynamic bool
		cause   error
		missing bool
		status  int
	}{
		{name: "valid application", status: 200},
		{name: "valid device", device: true, status: 200},
		{name: "expired application", missing: true, status: 400},
		{name: "expired device", device: true, missing: true, status: 400},
		{name: "application database unavailable", cause: upstream, status: 503},
		{name: "device database unavailable", device: true, cause: upstream, status: 503},
		{name: "dynamic metadata database unavailable", dynamic: true, cause: upstream, status: 503},
		{name: "cancelled source lookup", cause: context.Canceled, status: 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(map[string]any{"Binding": security.Digest("browser-token"), "Auth": map[string]string{"client_id": "client"}, "MetadataVersion": 1})

			if err != nil {
				t.Fatal(err)
			}

			if !tc.dynamic {
				raw = []byte(data.StrConcat(`{"Binding":"`, security.Digest("browser-token"), `","Auth":{"client_id":"client"}}`))
			}

			queries := 0
			engine := testutil.SQLEngine(t, testutil.SQLFixture{Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
				queries++

				if tc.cause != nil && (!tc.dynamic || queries > 1) {
					return nil, tc.cause
				}

				if tc.missing {
					return testutil.SQLRows([]string{"data", "revision"}), nil
				}

				if tc.device {
					return testutil.SQLRows([]string{"binding", "client_id"}, []driver.Value{security.Digest("browser-token"), "client"}), nil
				}

				return testutil.SQLRows([]string{"data", "revision"}, []driver.Value{string(raw), int64(0)}), nil
			}})
			previous := database.E
			database.E = engine
			defer func() { database.E = previous }()
			// 捕获公共响应和原始的依赖原因
			var failure error
			app := fiber.New(fiber.Config{ErrorHandler: func(c fiber.Ctx, err error) error {
				failure = err
				status, message, _ := httpfault.Classify(err)
				return c.Status(status).SendString(message)
			}})
			app.Use(func(c fiber.Ctx) error {
				c.SetContext(repository.WithAuditContext(c.Context(), repository.AuditContext{}))
				return c.Next()
			})
			app.Post("/source", browserauth.Source, func(c fiber.Ctx) error {
				if auth.CurrentSourceApplication(c.Context()).ID != "client" {
					t.Error("valid source did not bind its application")
				}

				return c.SendStatus(200)
			})
			id := "application-request"

			if tc.device {
				id = "device.request"
			}

			req := httptest.NewRequest("POST", "/source", strings.NewReader(data.StrConcat(`{"request_id":"`, id, `"}`)))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Cookie", data.StrConcat(auth.CookieName("browser"), "=browser-token"))
			response, err := app.Test(req)

			if err != nil {
				t.Fatal(err)
			}

			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)

			if err != nil || response.StatusCode != tc.status || strings.Contains(string(body), "private") {
				t.Fatal("source failure was not mapped to a stable response", response.StatusCode, string(body), err)
			}

			if tc.cause != nil && !errors.Is(failure, tc.cause) {
				t.Fatal("source discarded its upstream cause", failure)
			}

			var typed *pq.Error

			if errors.Is(tc.cause, upstream) && (!errors.As(failure, &typed) || typed != upstream) {
				t.Fatal("source discarded its typed database cause", failure)
			}
		})
	}
}
