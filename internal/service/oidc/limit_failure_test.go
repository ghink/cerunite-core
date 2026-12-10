package oidc

import (
	"context"
	"database/sql/driver"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/dynamic"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"go.gh.ink/toolbox/data"
)

// TestProtocolLimiterFailureResponses 区分协议配额与不可用的依赖项
func TestProtocolLimiterFailureResponses(t *testing.T) {
	oldCache, oldDatabase, oldStorage := cache.R, database.E, S
	t.Cleanup(func() { cache.R, database.E, S = oldCache, oldDatabase, oldStorage })
	if err := security.Init(base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901")), 1); err != nil {
		t.Fatal(err)
	}
	database.E = testutil.SQLEngine(t, testutil.SQLFixture{Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
		return testutil.SQLRows([]string{"dynamic"}, []driver.Value{true}), nil
	}})
	S = &Storage{metadata: dynamic.NewRegistry()}

	// 区分每个协议端点的配额拒绝和缓存中断
	for _, tc := range []struct {
		name              string
		handler           http.HandlerFunc
		path, body        string
		limitedStatus     int
		unavailableStatus int
	}{
		{"device authorisation", authoriseDevice, "/device_authorization", "client_id=client&scope=openid", 429, 503},
		{"device exchange", deviceExchange, "/oauth/token",
			data.StrConcat("client_id=client&grant_type=", url.QueryEscape(deviceGrant), "&device_code=", security.Token()), 429, 503},
		{"impersonation", impersonationExchange, "/oauth/token", "", 429, 503},
		{"metadata", func(w http.ResponseWriter, r *http.Request) {
			_, _, _ = prepareMetadata(w, r, url.Values{"client_id": {"https://client.example/metadata"}})
		}, "/authorize", "", 429, 503},
	} {
		for _, unavailable := range []bool{false, true} {
			t.Run(data.StrConcat(tc.name, map[bool]string{false: " limited", true: " unavailable"}[unavailable]), func(t *testing.T) {
				var cause error
				want := tc.limitedStatus

				if unavailable {
					cause = context.DeadlineExceeded
					want = tc.unavailableStatus
				}
				cache.R = testutil.RateLimitRedis(t, 1000, cause)
				req := httptest.NewRequest("POST", tc.path, strings.NewReader(tc.body))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				response := httptest.NewRecorder()
				tc.handler(response, req)
				code := "server_error"
				if tc.name == "metadata" {
					code = "temporarily_unavailable"
				}
				if response.Code != want || (unavailable || tc.name == "metadata") && !strings.Contains(response.Body.String(), data.StrConcat(`"error":"`, code, `"`)) {
					t.Fatal("protocol limiter failure was misclassified", response.Code, response.Body.String())
				}
			})
		}
	}
}
