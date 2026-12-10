package oidc

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"github.com/lib/pq"
	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"go.gh.ink/toolbox/data"
)

// TestAccessTokenFailureClassification 将权限拒绝和基础设施原因作为不同的类别进行区分
func TestAccessTokenFailureClassification(t *testing.T) {
	cause := &pq.Error{Code: "08006", Message: "PRIVATE connection diagnostic"}
	for _, scenario := range []struct {
		name string
		err  error
		code string
	}{
		{"missing", sql.ErrNoRows, "invalid_token"},
		{"missing account", apperrors.ErrRecordNotFound, "invalid_token"},
		{"revoked family", op.ErrInvalidRefreshToken, "invalid_token"},
		{"revoked grant", protocol.ErrInvalidGrant(), "invalid_token"},
		{"disabled application", protocol.ErrInvalidClient(), "invalid_token"},
		{"disabled account", protocol.ErrAccessDenied(), "invalid_token"},
		{"database outage", cause, "server_error"},
		{"classified outage", storageFailure(cause, "fixture.read"), "server_error"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			failure := accessTokenFailure(scenario.err)
			mapped := protocolFailure(failure, "fixture.access").(*protocol.Error)

			if string(mapped.ErrorType) != scenario.code || !errors.Is(mapped, scenario.err) {
				t.Fatal("bearer failure lost its classification or original cause")
			}
			if scenario.code == "invalid_token" && !errors.Is(mapped, apperrors.ErrOIDCAccessTokenInvalid) {
				t.Fatal("invalid bearer authority lost its application category")
			}
			if strings.Contains(mapped.Error(), "PRIVATE") {
				t.Fatal("protocol error exposed private diagnostics")
			}
		})
	}
}

// TestTokenAuthenticationFailureBoundary 在浏览器端保留交互式错误，并终止令牌授权
func TestTokenAuthenticationFailureBoundary(t *testing.T) {
	original := protocol.ErrLoginRequired().WithDescription("PRIVATE authentication detail")
	for _, token := range []bool{false, true} {
		ctx := withProtocolState(context.Background(), protocolRequestState{tokenEndpoint: token})
		mapped := contextualProtocolFailure(ctx, original, "fixture.auth").(*protocol.Error)
		wanted := protocol.LoginRequired
		fault := apperrors.ErrAuthorisationAuthenticationRequired
		if token {
			wanted = protocol.InvalidGrant
			fault = apperrors.ErrOAuthInvalidGrant
		}
		if !errors.Is(mapped, fault) || apperrors.ServerFailure(mapped) {
			t.Fatal("protocol stage lost its application failure category")
		}
		if mapped.ErrorType != wanted || mapped.Description != "" || !errors.Is(mapped, original) || original.ErrorType != protocol.LoginRequired {
			t.Fatal("token mapping changed browser semantics or lost its cause")
		}
	}
}

// TestUserinfoFailureResponse 在不重新修改拒绝原因或服务中断的情况下恢复持有者状态
func TestUserinfoFailureResponse(t *testing.T) {
	for _, scenario := range []struct {
		name            string
		state           protocolFailureState
		input, status   int
		code, challenge string
	}{
		{"expired grant", protocolFailureState{invalidToken: true}, 403, 401, "invalid_token", `Bearer error="invalid_token"`},
		{"malformed bearer", protocolFailureState{bearerPresented: true}, 401, 401, "invalid_token", `Bearer error="invalid_token"`},
		{"missing bearer", protocolFailureState{}, 401, 401, "", "Bearer"},
		{"origin denial", protocolFailureState{}, 403, 403, "", ""},
		{"outage", protocolFailureState{failure: apperrors.ErrServiceUnavailable, invalidToken: true}, 403, 500, "server_error", ""},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			writer := &protocolResponse{ResponseWriter: recorder, providerFailure: &scenario.state, userinfo: true}

			writer.Header().Set("Location", "PRIVATE")
			writer.Header().Set("Content-Length", "99")
			writer.WriteHeader(scenario.input)
			_, _ = writer.Write([]byte("provider body"))
			writer.WriteHeader(200)

			if recorder.Code != scenario.status || recorder.Header().Get("WWW-Authenticate") != scenario.challenge {
				t.Fatal("user-information failure lost its HTTP status or bearer challenge")
			}
			if scenario.code != "" && (writer.protocolError != scenario.code || writer.status != scenario.status ||
				strings.Contains(recorder.Body.String(), "provider") || recorder.Header().Get("Location") != "" ||
				recorder.Header().Get("Content-Length") != "" || recorder.Header().Get("Cache-Control") != "no-store") {
				t.Fatal("replacement failure retained discarded provider state")
			}
		})
	}
}

// TestUserinfoOutageBoundary 隐去存储中断，将错误视为由提供方引起的服务器故障
func TestUserinfoOutageBoundary(t *testing.T) {
	oldDB, oldStorage, oldProvider := database.E, S, Provider
	t.Cleanup(func() { database.E, S, Provider = oldDB, oldStorage, oldProvider })
	cause := &pq.Error{Code: "08006", Message: "PRIVATE connection diagnostic"}
	database.E = testutil.SQLEngine(t, testutil.SQLFixture{
		Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) { return nil, cause },
	})
	S = &Storage{}
	var err error
	Provider, err = op.NewProvider(&op.Config{}, &protocolStorage{storage: S}, op.StaticIssuer("https://issuer.example"))
	if err != nil {
		t.Fatal(err)
	}
	token, err := Provider.Crypto().Encrypt(strings.Join([]string{security.Token(), security.UID()}, ":"))
	if err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest("GET", "https://issuer.example/userinfo", nil)
	request.Header.Set("Authorization", data.StrConcat("Bearer ", token))
	response := httptest.NewRecorder()
	Handler().ServeHTTP(response, request)
	if response.Code != 500 || !strings.Contains(response.Body.String(), `"error":"server_error"`) ||
		strings.Contains(response.Body.String(), "PRIVATE") || response.Header().Get("WWW-Authenticate") != "" {
		t.Fatal("storage outage was misclassified or disclosed")
	}
	if err := S.claims(context.Background(), new(protocol.UserInfo), security.UID(), nil); !errors.Is(err, cause) {
		t.Fatal("user-information account lookup lost its infrastructure cause")
	}
}
