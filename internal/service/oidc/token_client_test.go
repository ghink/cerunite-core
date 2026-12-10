package oidc

import (
	"context"
	"database/sql/driver"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"github.com/zitadel/schema"
	"go.gh.ink/toolbox/data"
)

// TestProtocolFormFailure 保留解析器原因并写入常见的公共 OAuth 响应
func TestProtocolFormFailure(t *testing.T) {
	for _, body := range []string{"value=%", data.StrConcat("value=", strings.Repeat("x", 64*1024))} {
		r := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		err := parseProtocolForm(w, r)
		var encoding url.EscapeError
		var size *http.MaxBytesError
		if !errors.Is(err, apperrors.ErrOAuthInvalidRequest) || !errors.As(err, &encoding) && !errors.As(err, &size) {
			t.Fatal("form failure lost its protocol category or parser cause")
		}
		rejectProtocol(w, err)
		if w.Code != http.StatusBadRequest || w.Header().Get("Cache-Control") != "no-store" || w.Body.String() != "{\"error\":\"invalid_request\"}\n" {
			t.Fatal("form failure changed its public response")
		}
	}
}

// TestSingleTokenParameters 区分单值授权字段和可重复扩展字段
func TestSingleTokenParameters(t *testing.T) {
	form := url.Values{"grant_type": {"authorization_code"}, "resource": {"first", "second"}}
	if !singleTokenParameters(form) {
		t.Fatal("repeatable extension was rejected")
	}
	for _, name := range []string{"grant_type", "code", "refresh_token", "code_verifier", "scope", "client_id", "client_secret", "redirect_uri"} {
		if singleTokenParameters(url.Values{name: {"value", "value"}}) {
			t.Errorf("repeated single-valued field accepted: %s", name)
		}
	}

	// 在发送具有模糊作用域的请求之前，要求公开错误信息
	form.Set("grant_type", "refresh_token")
	form["scope"] = []string{"openid", "openid"}
	r := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	if !routeProtocolGrant(w, r) || w.Code != http.StatusBadRequest || w.Body.String() != "{\"error\":\"invalid_request\"}\n" {
		t.Fatal("ambiguous token form reached grant dispatch")
	}
}

// TestTokenClientIdentityMatchesProvider 将接受的身份来源与提供方的实际解码器进行比较
func TestTokenClientIdentityMatchesProvider(t *testing.T) {
	id := "https://client.example/metadata"

	for _, tc := range []struct {
		name, query, body, basic, want string
		invalid                        bool
	}{
		{"body", "", data.StrConcat("client_id=", url.QueryEscape(id)), "", id, false},
		{"query", data.StrConcat("client_id=", url.QueryEscape(id)), "", "", id, false},
		{"raw_basic", "", "", id, "https", false},
		{"encoded_basic", "", "", url.QueryEscape(id), id, false},
		{"matching_basic_and_body", "", data.StrConcat("client_id=", url.QueryEscape(id)), url.QueryEscape(id), id, false},
		{"single_decode", "", "", url.QueryEscape(url.QueryEscape(id)), url.QueryEscape(id), false},
		{"duplicate_body", "", "client_id=first&client_id=second", "", "", true},
		{"query_body_conflict", "client_id=first", "client_id=second", "", "", true},
		{"basic_body_conflict", "", "client_id=first", "second", "", true},
		{"invalid_basic_escape", "", "", "bad%ZZ", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest("POST", data.StrConcat("https://issuer.example/oauth/token?", tc.query), strings.NewReader(tc.body))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

			if tc.basic != "" {
				request.SetBasicAuth(tc.basic, "fixture-secret")
			}

			if err := request.ParseForm(); err != nil {
				t.Fatal(err)
			}

			actual, err := tokenClientID(request)

			if tc.invalid {
				if !errors.Is(err, apperrors.ErrRequestInvalid) {
					t.Fatal("ambiguous identity accepted", err)
				}

				return
			}

			if err != nil || actual != tc.want {
				t.Fatal("effective client identity changed", actual, err)
			}
			// 将解析出的身份与提供方实际识别的身份核对
			decoder := schema.NewDecoder()
			decoder.IgnoreUnknownKeys(true)
			decoded := new(protocol.RefreshTokenRequest)

			if err := op.ParseAuthenticatedTokenRequest(request, decoder, decoded); err != nil || decoded.ClientID != actual {
				t.Fatal("metadata and provider selected different clients", err)
			}
		})
	}
}

// TestDynamicTokenLookupRequiresSnapshot 在读取持久化元数据之前就失败，且未请求快照
func TestDynamicTokenLookupRequiresSnapshot(t *testing.T) {
	previous := database.E
	queries := 0
	database.E = testutil.SQLEngine(t, testutil.SQLFixture{Query: func(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
		queries++

		if queries > 1 {
			return nil, apperrors.ErrServiceUnavailable
		}

		return testutil.SQLRows([]string{"id", "kind", "dynamic"}, []driver.Value{"https://client.example/metadata", "public", true}), nil
	}})
	t.Cleanup(func() { database.E = previous })
	ctx := withProtocolState(context.Background(), protocolRequestState{tokenEndpoint: true})
	_, err := new(Storage).GetClientByClientID(ctx, "https://client.example/metadata")
	var failure *protocol.Error

	if !errors.As(err, &failure) || failure.ErrorType != "invalid_client" || !errors.Is(err, apperrors.ErrDynamicClientUnavailable) || queries != 1 {
		t.Fatal("missing token metadata snapshot did not fail closed", queries, err)
	}
}
