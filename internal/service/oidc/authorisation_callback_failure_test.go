package oidc

import (
	"context"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"github.com/lib/pq"
)

// TestCallbackStorageFailureRemainsRetryable 将失败的回调数据与无效的浏览器权限数据区分开来
func TestCallbackStorageFailureRemainsRetryable(t *testing.T) {
	previousDB, previousStorage := database.E, S
	t.Cleanup(func() { database.E, S = previousDB, previousStorage })
	cause := &pq.Error{Code: "08006", Message: "PRIVATE callback storage diagnostic"}
	database.E = testutil.SQLEngine(t, testutil.SQLFixture{
		Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) { return nil, cause },
	})
	S = &Storage{}
	response := httptest.NewRecorder()
	capture := &protocolResponse{ResponseWriter: response, status: 200}
	request := httptest.NewRequest("GET", "https://issuer.example/authorize/callback?id=fixture", nil)
	authorisationCallback(capture, request, browserContext{}, "en")
	var body map[string]string

	if json.Unmarshal(response.Body.Bytes(), &body) != nil || response.Code != 503 || body["error"] != "server_error" ||
		strings.Contains(response.Body.String(), "PRIVATE") || !errors.Is(capture.failure, cause) ||
		!errors.Is(capture.failure, apperrors.ErrServiceUnavailable) {
		t.Fatal("callback storage failure lost its safe retryable response or retained cause", response.Code)
	}
}
