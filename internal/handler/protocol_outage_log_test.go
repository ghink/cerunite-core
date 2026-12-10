package handler

import (
	"context"
	"database/sql/driver"
	"encoding/json"
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/logger"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"github.com/gofiber/fiber/v3"
	"github.com/lib/pq"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// testProtocolOutageLog 验证实际刷新中断是否产生了一个经过清理的边界日志
func testProtocolOutageLog(t *testing.T, app *fiber.App) {
	runtime, _ := fiber.GetState[Runtime](app.State(), runtimeKey)
	oldLogger := logger.L
	t.Cleanup(func() {
		app.State().Set(runtimeKey, runtime)
		logger.L = oldLogger
	})
	cause := &pq.Error{Code: "08006", Message: "private refresh diagnostics"}
	engine := testutil.SQLEngine(t, testutil.SQLFixture{
		Query: func(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
			if strings.Contains(query, "oidc_clients") {
				return testutil.SQLRows([]string{"id", "kind", "disabled", "dynamic"}, []driver.Value{"client", "public", false, false}), nil
			}
			return nil, cause
		},
		Exec: func(context.Context, string, []driver.NamedValue) (driver.Result, error) {
			return driver.RowsAffected(1), nil
		},
	})

	outage := runtime
	outage.Database = engine
	app.State().Set(runtimeKey, outage)

	// 捕获失败的刷新查询的协议边界记录
	core, records := observer.New(zapcore.DebugLevel)
	logger.L = zap.New(core)
	request := httptest.NewRequest("POST", "http://localhost:8080/oauth/token",
		strings.NewReader("grant_type=refresh_token&client_id=client&refresh_token=private-refresh"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := app.Test(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != 503 || !strings.Contains(string(body), `"error":"temporarily_unavailable"`) || records.Len() != 1 {
		t.Fatal("refresh outage was not mapped and logged once", response.StatusCode, string(body), records.Len(), err)
	}
	entry := records.All()[0]

	if entry.Level != zapcore.ErrorLevel || entry.ContextMap()["status"] != int64(503) {
		t.Fatal("protocol outage has incorrect log classification", entry)
	}
	fields := entry.ContextMap()
	raw, err := json.Marshal(fields)
	if err != nil || !strings.Contains(string(raw), "08006") || fields["route"] != "/oauth/token" || fields["operation"] != "oidc.TokenRequestByRefreshToken" ||
		fields["error"] != "oauth service unavailable" {
		t.Fatal("protocol outage lost its operation or database cause", fields, err)
	}
	if strings.Contains(string(raw), "private") {
		t.Fatal("protocol cause text leaked")
	}
	for _, field := range entry.Context {
		if strings.Contains(field.String, "private") {
			t.Fatal("protocol log exposed credentials or diagnostics")
		}
	}
}
