package handler

import (
	"context"
	"database/sql/driver"
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
)

// TestPublicConfigurationRetriesCapabilityOutage 验证投递中断是否能在初始化过程中安全避免失败
func TestPublicConfigurationRetriesCapabilityOutage(t *testing.T) {
	previous := database.E
	defer func() { database.E = previous }()
	database.E = testutil.SQLEngine(t, testutil.SQLFixture{Query: func(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
		if strings.Contains(query, "instance_settings") && !strings.Contains(query, "connectors") {
			return testutil.SQLRows([]string{"value"}, []driver.Value{`{"brand_name":"Account centre"}`}), nil
		}
		return nil, context.DeadlineExceeded
	}})
	app := testutil.App()
	registerAuthenticationRoutes(app.Group("/api/v1"))
	response, err := app.Test(httptest.NewRequest("GET", "/api/v1/public/config", nil))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != 503 || response.Header.Get("Cache-Control") != "no-store" || strings.Contains(string(body),
		"deadline") || strings.Contains(string(body), "email_enabled") {
		t.Fatal("connector outage became a successful capability result", response.StatusCode)
	}
}
