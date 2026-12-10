package oidc

import (
	"bytes"
	"context"
	"database/sql/driver"
	"errors"
	"log/slog"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"github.com/lib/pq"
	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"go.gh.ink/json"
)

// TestProtocolFailurePreservesCategoriesAndCauses 验证安全协议消息及其原始原因
func TestProtocolFailurePreservesCategoriesAndCauses(t *testing.T) {
	if protocolFailure(nil, "oidc.test") != nil {
		t.Fatal("nil failure changed")
	}
	cause := &pq.Error{Code: "08006", Message: "private database diagnostics"}
	scope := protocol.ErrInvalidScope().WithDescription("private description").WithParent(cause).WithReturnParentToClient(true)
	for _, tc := range []struct {
		name  string
		err   error
		code  string
		fault *apperrors.Fault
	}{
		{"database", cause, "server_error", apperrors.ErrInternal},
		{"expired refresh", apperrors.WithContext(op.ErrInvalidRefreshToken, "token.refresh"), "invalid_grant", apperrors.ErrOAuthInvalidGrant},
		{"scope", scope, "invalid_scope", apperrors.ErrOAuthInvalidScope},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := protocolFailure(tc.err, "oidc.test")
			var mapped *protocol.Error

			if !errors.As(err, &mapped) || string(mapped.ErrorType) != tc.code || !errors.Is(err, tc.err) {
				t.Fatal("category or cause lost", err)
			}
			if !errors.Is(err, tc.fault) || apperrors.ServerFailure(err) != (tc.code == "server_error") {
				t.Fatal("unexpected application classification", err)
			}
			if !errors.Is(tc.err, op.ErrInvalidRefreshToken) {
				var original *pq.Error
				if !errors.As(err, &original) || original != cause {
					t.Fatal("typed cause lost")
				}
			}
			raw, e := json.Marshal(mapped)
			if e != nil || strings.Contains(string(raw), "private") || strings.Contains(err.Error(), "private") {
				t.Fatal("diagnostics exposed", string(raw), e)
			}
		})
	}
}

// TestProtocolFailureOnlyRetainsFixedGuidance 验证仅保留可公开的详情并丢弃其他描述
func TestProtocolFailureOnlyRetainsFixedGuidance(t *testing.T) {
	for _, value := range []struct {
		input, want string
	}{
		{"unsupported response mode", "unsupported response mode"},
		{"private caller value", ""},
	} {
		failure := protocolFailure(protocol.ErrInvalidRequest().WithDescription("%s", value.input), "oidc.test")
		var result *protocol.Error
		if !errors.As(failure, &result) || result.Description != value.want {
			t.Fatalf("unexpected public description for %q", value.input)
		}
	}
}

// TestProtocolStorageRedactsIssuanceFailures 验证令牌和授权响应，隐去 SQL 诊断信息
func TestProtocolStorageRedactsIssuanceFailures(t *testing.T) {
	oldDB, oldLog := database.E, slog.Default()
	t.Cleanup(func() { database.E = oldDB; slog.SetDefault(oldLog) })
	cause := &pq.Error{Code: "08006", Message: "private database diagnostic marker"}
	req := &Request{
		Proof:    model.NewAuthenticationProof(model.FactorPassword),
		ID:       "request",
		Subject:  "subject",
		Complete: true,
		Auth: protocol.AuthRequest{
			ClientID:     "client",
			RedirectURI:  "https://client.example/callback",
			ResponseType: protocol.ResponseTypeCode,
			State:        "opaque-state",
		},
	}
	raw, _ := json.Marshal(req)

	// 允许权限查询，但对使用私有数据库的写入操作进行失败处理，以进行数据库诊断
	database.E = testutil.SQLEngine(t, testutil.SQLFixture{
		Query: func(_ context.Context, q string, _ []driver.NamedValue) (driver.Rows, error) {
			switch {

			case strings.Contains(q, "FROM oidc_requests"):
				return testutil.SQLRows([]string{"data", "revision"}, []driver.Value{string(raw), int64(0)}), nil

			case strings.Contains(q, "FROM users"):
				return testutil.SQLRows([]string{"id", "disabled"}, []driver.Value{"user", false}), nil
			default:
				return testutil.SQLRows(
					[]string{
						"disabled",
						"kind",
						"secret_hash",
						"previous_secret_hash",
						"previous_secret_expires_at",
						"redirects",
						"access_token_seconds",
						"refresh_token_days",

						"max_session_age_seconds",
						"require_mfa",
						"allowed_scopes",
						"dynamic", "application_type",
					},
					[]driver.Value{false, "public", "", "", nil, "[]", int64(300), int64(30), int64(0), false, `["openid","offline_access"]`, false, "spa"},
				), nil
			}
		},
		Exec: func(context.Context, string, []driver.NamedValue) (driver.Result, error) { return nil, cause },
	})
	storage := &protocolStorage{storage: &Storage{}}
	provider, err := op.NewProvider(&op.Config{}, storage, op.StaticIssuer("https://issuer.example"))

	if err != nil {
		t.Fatal(err)
	}

	var logs bytes.Buffer
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	token := &TokenData{
		Proof:          model.NewAuthenticationProof(model.FactorPassword),
		Subject:        "subject",
		ClientID:       "client",
		Scopes:         []string{"openid", "offline_access"},
		AuthTime:       time.Now(),
		AbsoluteExpiry: time.Now().Add(time.Hour),
	}
	_, _, _, err = storage.CreateAccessAndRefreshTokens(context.Background(), token, "refresh")

	if !errors.Is(err, cause) || !errors.Is(err, apperrors.ErrInternal) {
		t.Fatal("token failure chain lost", err)
	}

	tokenResponse := httptest.NewRecorder()
	op.RequestError(tokenResponse, httptest.NewRequest("POST", "https://issuer.example/oauth/token", nil), err, nil)

	if tokenResponse.Code != 500 || !strings.Contains(tokenResponse.Body.String(), `"server_error"`) || strings.Contains(tokenResponse.Body.String(), "private") {
		t.Fatal("unsafe token response", tokenResponse.Body.String())
	}

	err = storage.SaveAuthCode(context.Background(), "request", "code")

	if !errors.Is(err, cause) {
		t.Fatal("code failure chain lost", err)
	}

	authResponse := httptest.NewRecorder()
	op.AuthRequestError(authResponse, httptest.NewRequest("GET", "https://issuer.example/authorize", nil), req, err, provider)
	callback, e := url.Parse(authResponse.Header().Get("Location"))

	if e != nil || callback.Query().Get(
		"error",
	) != "server_error" || callback.Query().Get("state") != "opaque-state" || strings.Contains(authResponse.Header().Get("Location"), "private") {
		t.Fatal("unsafe authorisation response", authResponse.Header(), e)
	}

	if strings.Contains(logs.String(), "private") {
		t.Fatal("raw diagnostics logged")
	}
}

// TestProtocolLoggingHasOneRequestOwner 仅在 HTTP 边界内验证是否抑制了提供方的日志记录
func TestProtocolLoggingHasOneRequestOwner(t *testing.T) {
	old := slog.Default()
	t.Cleanup(func() { slog.SetDefault(old) })
	var output bytes.Buffer
	slog.SetDefault(slog.New(slog.NewJSONHandler(&output, nil)))
	configureProtocolLogging()
	configureProtocolLogging()
	ctx := withProtocolState(context.Background(), protocolRequestState{ownsLogging: true})
	slog.Default().WithGroup("provider").With("credential", "private").ErrorContext(ctx, "private")
	if output.Len() != 0 {
		t.Fatal("protocol request was logged twice")
	}
	slog.Info("outside request")
	if !strings.Contains(output.String(), "outside request") {
		t.Fatal("unrelated logging suppressed")
	}
}
