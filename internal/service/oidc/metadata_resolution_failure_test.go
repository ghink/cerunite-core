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
	"git.ghink.net/ghink/cerunite-core/internal/service/dynamic"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"github.com/lib/pq"
)

// TestMetadataResolutionOutageIsRetryable 验证临时响应和保留的解决原因
func TestMetadataResolutionOutageIsRetryable(t *testing.T) {
	previousDB, previousStorage := database.E, S
	t.Cleanup(func() { database.E, S = previousDB, previousStorage })
	cause := &pq.Error{Code: "08006", Message: "PRIVATE connection diagnostic"}
	database.E = testutil.SQLEngine(t, testutil.SQLFixture{
		Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) { return nil, cause },
	})
	S = &Storage{metadata: dynamic.NewRegistry()}
	response := httptest.NewRecorder()
	capture := &protocolResponse{ResponseWriter: response, status: 200}
	request := httptest.NewRequest("POST", "https://issuer.example/oauth/token", nil)
	if _, ok := resolveMetadataSnapshot(capture, request, "https://client.example/metadata"); ok {
		t.Fatal("metadata resolution succeeded despite a database outage")
	}
	var failure map[string]string
	if json.Unmarshal(response.Body.Bytes(), &failure) != nil || response.Code != 503 || failure["error"] != "temporarily_unavailable" ||
		strings.Contains(response.Body.String(), "PRIVATE") || !errors.Is(capture.failure, cause) {
		t.Fatal("metadata outage lost its retryable boundary or safe retained cause", response.Code)
	}
}
