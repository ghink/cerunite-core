package oidc

import (
	"bytes"
	"context"
	"database/sql/driver"
	"errors"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"github.com/lib/pq"
	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"go.gh.ink/toolbox/data"
)

// TestProtocolGrantOutages 检查提供方的边界，以检测可重试的刷新和代码查找失败
func TestProtocolGrantOutages(t *testing.T) {
	oldDB, oldStorage, oldProvider, oldLog := database.E, S, Provider, slog.Default()
	t.Cleanup(func() { database.E, S, Provider = oldDB, oldStorage, oldProvider; slog.SetDefault(oldLog) })
	cause := &pq.Error{Code: "08006", Message: "private grant diagnostics"}
	for _, scenario := range []struct {
		grant, code string
		status      int
	}{{"refresh_token", "temporarily_unavailable", 503}, {"authorization_code", "server_error", 500}} {
		t.Run(scenario.grant, func(t *testing.T) {
			var logs bytes.Buffer
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
			configureProtocolLogging()
			database.E = testutil.SQLEngine(t, testutil.SQLFixture{
				Query: func(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
					if strings.Contains(query, "FROM oidc_refresh") || strings.Contains(query, "FROM oidc_codes") {
						return nil, cause
					}

					return testutil.SQLRows([]string{"id", "kind", "disabled", "dynamic"}, []driver.Value{"client", "public", false, false}), nil
				},
				Exec: func(context.Context, string, []driver.NamedValue) (driver.Result, error) {
					return driver.RowsAffected(1), nil
				},
			})
			S = &Storage{}
			var err error

			// 将依赖失败信息通过提供方和共享的 HTTP 边界传递
			Provider, err = op.NewProvider(&op.Config{GrantTypeRefreshToken: true}, &protocolStorage{storage: S}, op.StaticIssuer("https://issuer.example"))

			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(
				"POST",
				"https://issuer.example/oauth/token",
				strings.NewReader(data.StrConcat("grant_type=", scenario.grant, "&client_id=client&refresh_token=refresh&code=code")),
			)
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			response := httptest.NewRecorder()
			Handler().ServeHTTP(response, request)
			if response.Code != scenario.status || !strings.Contains(response.Body.String(), data.StrConcat(`"error":"`, scenario.code, `"`)) ||
				strings.Contains(response.Body.String(),
					"private") || strings.Contains(response.Body.String(), "invalid_grant") || logs.Len() != 0 {
				t.Fatal("grant outage lost safe boundary mapping or log ownership", response.Code, response.Body.String(), logs.String())
			}
		})
	}
}

// TestContextualProtocolFailureRetainsCause 验证响应标记是否保留了原始错误链
func TestContextualProtocolFailureRetainsCause(t *testing.T) {
	cause := &pq.Error{Code: "08006", Message: "private storage diagnostics"}
	state := &protocolFailureState{}
	ctx := withProtocolState(context.Background(), protocolRequestState{failure: state})
	err := contextualProtocolFailure(ctx, cause, "oidc.test")
	var mapped *protocol.Error
	var original *pq.Error
	if !errors.As(err, &mapped) || mapped.ErrorType != protocol.ServerError || !errors.As(state.failure, &original) || original != cause ||
		!errors.Is(state.failure, cause) {
		t.Fatal("protocol response marker lost category or typed cause", err)
	}
}
