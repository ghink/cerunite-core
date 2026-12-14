package auth_test

import (
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
)

// testPasskeyReauthentication 验证密码更新，清除多因素认证，新的签名通行密钥断言可以恢复它
func testPasskeyReauthentication(t *testing.T, virtual *virtualPasskey, origin string, request func(string, any, int) map[string]any) {
	t.Helper()
	session := request("/session", nil, 200)["session"].(map[string]any)
	if _, err := database.E.Exec("UPDATE sessions SET auth_time=now()-interval '1 hour' WHERE id=?", session["id"]); err != nil {
		t.Fatal(err)
	}
	request("/auth/reauth", map[string]any{"password": "test-password-long"}, 200)
	renewed := request("/session", nil, 200)["session"].(map[string]any)
	if renewed["mfa"] != false || renewed["method"] != "password" || renewed["id"] != session["id"] {
		t.Fatal("password renewal retained historical passkey authority", renewed)
	}
	ceremony := request("/passkey/begin", map[string]any{}, 200)
	assertion := virtual.assert(t, ceremony["public_key"].(map[string]any), origin, 0x05, 4)
	fresh := request("/passkey/finish", map[string]any{"challenge_id": ceremony["challenge_id"], "credential": assertion}, 200)["session"].(map[string]any)
	if fresh["mfa"] != true || fresh["method"] != "passkey" {
		t.Fatal("a newly verified passkey did not establish MFA", fresh)
	}
}
