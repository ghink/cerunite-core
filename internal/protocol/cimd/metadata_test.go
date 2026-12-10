package cimd

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"go.gh.ink/toolbox/data"
)

const testID = "https://client.example/oauth/metadata.json"

// example 构建有效的客户端元数据测试数据
func example() map[string]any {
	return map[string]any{
		"client_id": testID, "client_name": "演示应用 Demo",
		"redirect_uris":                         []string{"https://app.example/callback", "http://127.0.0.1/callback"},
		"grant_types":                           []string{"authorization_code", "refresh_token", "unsupported"},
		"response_types":                        []string{"code", "unsupported"},
		"token_endpoint_auth_methods_supported": []string{"private_key_jwt", "none"},
		"scope":                                 "openid profile email phone offline_access unsupported",
		"client_uri":                            "https://different.example/about",
	}
}

// encode 将测试数据元数据编码为 JSON 格式
func encode(t *testing.T, value any) []byte {
	t.Helper()
	b, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestPublicProfile 验证公共资料
func TestPublicProfile(t *testing.T) {
	m, err := Parse(encode(t, example()), testID)
	if err != nil || m.ClientID != testID || m.Name != "演示应用 Demo" || !m.Refresh || len(m.Scopes) != 5 || m.ClientURI != "https://different.example/about" {
		t.Fatalf("unexpected effective metadata: %+v %v", m, err)
	}
	minimal := map[string]any{"client_id": testID, "redirect_uris": []string{"https://app.example/callback"}}
	m, err = Parse(encode(t, minimal), testID)
	if err != nil || m.Refresh || len(m.Scopes) != 5 || m.Name != "client.example" {
		t.Fatalf("defaults: %+v %v", m, err)
	}
	// 对象属性、重定向列表或不受支持的扩展可能重新排序
	// 单纯调整这些顺序不会改变生效的安全配置版本或展示版本
	a := example()
	b := example()

	b["redirect_uris"] = []string{"http://127.0.0.1/callback", "https://app.example/callback"}
	b["extension"] = map[string]any{"ignored": true}
	first, _ := Parse(encode(t, a), testID)
	second, err := Parse(encode(t, b), testID)
	if err != nil || first.Fingerprint() != second.Fingerprint() {
		t.Fatal("irrelevant changes produced a new fingerprint", err)
	}
	b["client_name"] = "Changed brand"
	second, _ = Parse(encode(t, b), testID)
	if first.Fingerprint() == second.Fingerprint() {
		t.Fatal("display change did not produce a new fingerprint")
	}
}

// TestMetadataRejects 验证元数据拒绝
func TestMetadataRejects(t *testing.T) {
	tests := []struct {
		name  string
		key   string
		value any
	}{
		{"id_mismatch", "client_id", "https://other.example/metadata"},
		{"explicit_default_port_is_different", "client_id", "https://client.example:443/oauth/metadata.json"},
		{"id_null", "client_id", nil},
		{"secret_null", "client_secret", nil},
		{"secret_expiry_zero", "client_secret_expires_at", 0},
		{"private_jwk", "jwks", map[string]any{"keys": []any{map[string]any{"kty": "RSA", "d": "private"}}}},
		{"symmetric_jwk", "jwks", map[string]any{"keys": []any{map[string]any{"kty": "oct", "k": "secret"}}}},
		{"nested_private_jwk", "ignored", []any{map[string]any{"kty": "EC", "d": nil}}},

		{"bad_jwks", "jwks", nil},
		{"bad_jwks_keys", "jwks", map[string]any{"keys": []any{nil}}},
		{"jwk_http", "jwks_uri", "http://keys.example/jwks"},
		{"symmetric_method", "token_endpoint_auth_methods_supported", []string{"none", "client_secret_basic"}},
		{"private_only", "token_endpoint_auth_methods_supported", []string{"private_key_jwt"}},
		{"empty_methods", "token_endpoint_auth_methods_supported", []string{}},
		{"methods_null", "token_endpoint_auth_methods_supported", nil},
		{"conflicting_method", "token_endpoint_auth_method", "client_secret_post"},
		{"no_code_grant", "grant_types", []string{"client_credentials"}},
		{"empty_grants", "grant_types", []string{}},
		{"grants_null", "grant_types", nil},
		{"no_code_response", "response_types", []string{"token"}},
		{"empty_responses", "response_types", []string{}},

		{"no_openid_scope", "scope", "profile admin"},
		{"bad_scope", "scope", "openid\tprofile"},
		{"double_space_scope", "scope", "openid  profile"},
		{"empty_redirects", "redirect_uris", []string{}},
		{"duplicate_redirect", "redirect_uris", []string{"https://app.example/cb", "https://app.example/cb"}},
		{"wildcard_redirect", "redirect_uris", []string{"https://*.example/cb"}},
		{"relative_redirect", "redirect_uris", []string{"/cb"}},
		{"http_remote_redirect", "redirect_uris", []string{"http://app.example/cb"}},
		{"loopback_subdomain", "redirect_uris", []string{"http://localhost.evil.example/cb"}},
		{"custom_scheme", "redirect_uris", []string{"custom:/cb"}},
		{"redirect_fragment", "redirect_uris", []string{"https://app.example/cb#"}},
		{"redirect_userinfo", "redirect_uris", []string{"https://foo@app.example/cb"}},
		{"name_bidi", "client_name", "Trusted\u202eApp"},
		{"name_newline", "client_name", "Trusted\nApp"},
		{"name_long", "client_name", strings.Repeat("字", 121)},
		{"name_empty", "client_name", ""},
		{"info_javascript", "client_uri", "javascript:alert(1)"},
		{"info_http", "policy_uri", "http://app.example/privacy"},
		{"info_invalid", "tos_uri", []string{"https://app.example/terms"}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			doc := example()
			doc[test.key] = test.value
			_, err := Parse(encode(t, doc), testID)
			if err == nil {
				t.Fatal("accepted invalid document")
			}
			if test.key == "client_id" && !errors.Is(err, apperrors.ErrClientMetadataIdentity) {
				t.Fatalf("identifier mismatch must have a terminal classification: %v", err)
			}
		})
	}

	doc := example()
	doc["jwks"] = map[string]any{"keys": []any{map[string]any{"kty": "RSA", "n": "public", "e": "AQAB"}}}
	doc["jwks_uri"] = "https://keys.example/jwks"
	if _, err := Parse(encode(t, doc), testID); err == nil {
		t.Fatal("accepted both jwks and jwks_uri")
	}
	delete(doc, "jwks_uri")
	if _, err := Parse(encode(t, doc), testID); err != nil {
		t.Fatal("public keys should be accepted without fetching or using them", err)
	}
	delete(doc, "token_endpoint_auth_methods_supported")
	doc["token_endpoint_auth_method"] = "none"

	if _, err := Parse(encode(t, doc), testID); err != nil {
		t.Fatal("legacy singular none", err)
	}
	// 不匹配不应通过额外的信任失败来隐藏
	doc["client_id"] = "https://other.example/metadata"
	doc["client_secret"] = "secret"
	if _, err := Parse(encode(t, doc), testID); !errors.Is(err, apperrors.ErrClientMetadataIdentity) {
		t.Fatal("client ID mismatch classification was hidden", err)
	}
}

// TestStrictJSON 验证严格的 JSON 格式
func TestStrictJSON(t *testing.T) {
	valid := data.StrConcat(`{"client_id":"`, testID, `","redirect_uris":["https://app.example/cb"]}`)
	fields := strings.TrimSuffix(valid, "}")
	atLimit := data.StrConcat(fields, `,"extension":`, strings.Repeat("[", 15), "null", strings.Repeat("]", 15), "}")
	if _, err := Parse([]byte(atLimit), testID); err != nil {
		t.Fatal("rejected a value at the metadata nesting limit", err)
	}
	surrogate := data.StrConcat(fields, `,"client_name":"\ud800"}`)
	if metadata, err := Parse([]byte(surrogate), testID); err != nil || metadata.Name != string(utf8.RuneError) {
		t.Fatal("escaped surrogate changed the client display name", err)
	}

	for name, raw := range map[string]string{
		"array": `[]`, "null": `null`, "trailing": data.StrConcat(valid, `{}`),
		"duplicate":         data.StrConcat(`{"client_id":"`, testID, `","client_id":"`, testID, `","redirect_uris":["https://app.example/cb"]}`),
		"escaped_duplicate": data.StrConcat(fields, `,"client_\u0069d":"`, testID, `"}`),
		"nested_duplicate":  data.StrConcat(fields, `,"ignored":{"key":1,"key":2}}`),
		"deep":              data.StrConcat(fields, `,"ignored":`, strings.Repeat("[", 16), "null", strings.Repeat("]", 16), "}"),
		"large":             data.StrConcat(valid, strings.Repeat(" ", MaxDocumentBytes)),
		"invalid_utf8":      data.StrConcat(fields, ",\"client_name\":\"\xff\"}"),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(raw), testID); !errors.Is(err, apperrors.ErrClientMetadataInvalid) {
				t.Fatal("expected invalid metadata", err)
			}
		})
	}
}

// TestIdentifierAndRedirectBinding 验证标识符和重定向绑定
func TestIdentifierAndRedirectBinding(t *testing.T) {
	for _, raw := range []string{testID, "HTTPS://client.example/metadata", "https://client.example:443/metadata",
		"https://client.example/metadata?version=1", "https://[2606:4700:4700::1111]/metadata"} {
		if _, err := Identifier(raw); err != nil {
			t.Errorf("valid identifier %q: %v", raw, err)
		}
	}
	for _, raw := range []string{
		"https://client.example", "https://client.example/", "http://client.example/metadata",
		"https://user@client.example/metadata", "https://client.example/metadata#", "https://client.example/../metadata",
		"https://client.example/%2e/metadata", "https://client.example/%2E%2e/metadata", "https://client.example/a%2fb",
		"https://client.example:/metadata", "https://client.example:0/metadata", "https://client.example:65536/metadata",
		"https://client.example./metadata", "https://client.example\\@evil.example/metadata", "https://client.example/\nmetadata",
		data.StrConcat("https://client.example/", strings.Repeat("a", MaxURLBytes)),
	} {
		if _, err := Identifier(raw); err == nil {
			t.Errorf("accepted identifier %q", raw)
		}
	}
	registered := []string{"https://app.example/cb?x=1", "http://127.0.0.1/cb?x=1", "http://[::1]:3000/return", "http://localhost/cb"}

	for _, raw := range []string{"https://app.example/cb?x=1", "http://127.0.0.1:52311/cb?x=1", "http://[::1]:54321/return", "http://localhost:54321/cb"} {
		if !MatchesRedirect(registered, raw) {
			t.Errorf("valid callback rejected: %s", raw)
		}
	}
	for _, raw := range []string{
		"https://app.example:443/cb?x=1", "https://evil.example/cb?x=1", "http://localhost/cb?x=1",
		"http://127.0.0.2/cb?x=1", "http://127.0.0.1/cb?x=2", "http://127.0.0.1/cb?x=1&y=2",
		"http://127.0.0.1/%63b?x=1", "http://127.0.0.1/cb?x=1#", "http://127.0.0.1@evil.example/cb?x=1",
		"https://127.0.0.1/cb?x=1", "http://[::1]:54321/cb", "http://localhost.evil.example/cb",
	} {
		if MatchesRedirect(registered, raw) {
			t.Errorf("callback escaped binding: %s", raw)
		}
	}
}

// FuzzParse 校验输入方式多样化
func FuzzParse(f *testing.F) {
	f.Add([]byte(data.StrConcat(`{"client_id":"`, testID, `","redirect_uris":["https://app.example/cb"]}`)))
	f.Add([]byte(`{"a":{"a":0,"a":1}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := Parse(b, testID)
		if err == nil {
			if m.ClientID != testID || len(m.Redirects) == 0 || len(m.Fingerprint()) != 64 {
				t.Fatal("invalid successful metadata")
			}
			for _, uri := range m.Redirects {
				if Redirect(uri) != nil {
					t.Fatal("invalid successful redirect")
				}
			}
		}
	})
}
