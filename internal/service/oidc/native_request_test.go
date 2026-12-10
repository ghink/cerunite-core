package oidc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"go.gh.ink/toolbox/data"
)

// nativeStart 保留属于一个原生登录请求的凭证和响应
type nativeStart struct {
	handle, verifier string
	body, result     map[string]any
}

// expectNativeStatus 验证原生流程操作的响应状态
func expectNativeStatus(t *testing.T, got, want int, data any) {
	t.Helper()
	if got != want {
		t.Fatalf("status %d want %d: %v", got, want, data)
	}
}

// call 提交一个原生请求，并检查其 JSON 和 Cookie 边界
func (fixture *nativeFixture) call(t *testing.T, path string, body any, web bool) (int, map[string]any) {
	t.Helper()
	cache.R.Del(context.Background(), testutil.Must(cache.Key("limit:native-ip", "0.0.0.0")))
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", data.StrConcat("http://localhost:8080", path), bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if web {
		req.Header.Set("Origin", "http://localhost:3000")
	}
	res, err := fixture.app.Test(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()

	data := map[string]any{}
	if json.NewDecoder(res.Body).Decode(&data) != nil {
		t.Fatal("non JSON response")
	}
	if len(res.Cookies()) != 0 {
		t.Fatal("native issued a browser cookie")
	}
	return res.StatusCode, data
}

// begin 使用新的凭证验证器创建一个原生登录请求
func (fixture *nativeFixture) begin(t *testing.T, client model.Client, conn *identity.Connection, code string) nativeStart {
	t.Helper()
	verifier := security.Token()
	sum := sha256.Sum256([]byte(verifier))
	body := map[string]any{
		"client_id": client.ID, "connection_id": conn.ID, "platform_code": data.StrConcat(code, security.Token()), "redirect_uri": client.Redirects[0],
		"scopes": []string{"openid", "offline_access"}, "code_challenge": base64.RawURLEncoding.EncodeToString(sum[:]),
		"nonce": security.Token(), "state": security.Token(),
	}
	status, data := fixture.call(t, "/native/v1/login", body, false)
	expectNativeStatus(t, status, 201, data)
	if data["interaction_uri"] != nil {
		t.Fatal("hosted interaction survived")
	}
	return nativeStart{data["request_handle"].(string), verifier, body, data}
}

// nativeProof 为一次原生登录请求构建凭证字段
func nativeProof(st nativeStart, client model.Client) map[string]any {
	return map[string]any{"request_handle": st.handle, "client_id": client.ID, "code_verifier": st.verifier}
}

// interact 提交一个明确的与请求相关的凭证交互
func (fixture *nativeFixture) interact(t *testing.T, st nativeStart, client model.Client, action string, fields map[string]any) (int, map[string]any) {
	t.Helper()
	body := nativeProof(st, client)
	body["action"] = action
	maps.Copy(body, fields)
	return fixture.call(t, "/native/v1/interaction", body, false)
}

// poll 使用与请求绑定的凭证来消耗结果
func (fixture *nativeFixture) poll(t *testing.T, st nativeStart, client model.Client) (int, map[string]any) {
	return fixture.call(t, "/native/v1/result", nativeProof(st, client), false)
}

// verify 在验证之前，验证该受限制的 OTP，且不会暴露账号信息
func (fixture *nativeFixture) verify(t *testing.T, st nativeStart, client model.Client, identifier string) map[string]any {
	t.Helper()
	status, data := fixture.interact(t, st, client, "send_code", map[string]any{"identifier": identifier})
	expectNativeStatus(t, status, 200, data)
	if data["step"] != "code_required" || data["account"] != nil {
		t.Fatal("pre-verification enumeration", data)
	}
	status, data = fixture.interact(t, st, client, "verify_code", map[string]any{"challenge_id": data["challenge_id"], "code": "123456"})
	expectNativeStatus(t, status, 200, data)
	return data
}

// confirm 提交由签发方返回的明确确认信息
func (fixture *nativeFixture) confirm(t *testing.T, st nativeStart, client model.Client, data map[string]any) (int, map[string]any) {
	t.Helper()
	return fixture.interact(t, st, client, data["step"].(string), map[string]any{"confirmation_token": data["confirmation_token"]})
}

// approve 验证并明确确认现有的账号链接
func (fixture *nativeFixture) approve(t *testing.T, st nativeStart, client model.Client, u model.User) {
	t.Helper()
	data := fixture.verify(t, st, client, *u.Email)
	if data["step"] != "confirm_link" {
		t.Fatal(data)
	}
	status, data := fixture.confirm(t, st, client, data)
	expectNativeStatus(t, status, 200, data)
}

// token 将本地授权代码与凭证验证器进行交换
func (fixture *nativeFixture) token(t *testing.T, code string, st nativeStart, client model.Client) (int, map[string]any) {
	t.Helper()
	form := url.Values{
		"grant_type": {"authorization_code"}, "client_id": {client.ID}, "code": {code},
		"redirect_uri": {client.Redirects[0]}, "code_verifier": {st.verifier},
	}
	req := httptest.NewRequest("POST", "http://localhost:8080/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := fixture.app.Test(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	data := map[string]any{}
	if json.NewDecoder(res.Body).Decode(&data) != nil {
		t.Fatal("bad token JSON")
	}
	return res.StatusCode, data
}
