package model

import (
	"testing"

	"go.gh.ink/json"
)

// TestSharedDeliveryRoutePrecedence 验证持久化设置和提议设置如何选择投递连接器
func TestSharedDeliveryRoutePrecedence(t *testing.T) {
	instance := MessageRoutes{Email: map[string]string{"default": "system", "login": "system-login", "security": "system-security"}}
	cases := []struct {
		application string
		purpose     string
		want        string
	}{
		{`{}`, "login", "system-login"},
		{`{}`, "reset", "system"},
		{`{"default":"app"}`, "login", "app"},
		{`{"default":"app","login":"app-login"}`, "login", "app-login"},
		{`{"login":""}`, "login", "system-login"},
		{`{"default":"app","security":"app-security"}`, "security", "system-security"},
		{`{"invite":"app-invite"}`, "invite", "system"},
	}

	// 对每个应用路由核对实际生效的发件连接器
	for _, fixture := range cases {
		app := MessageRoutes{}
		if err := json.Unmarshal([]byte(fixture.application), &app.Email); err != nil {
			t.Fatal(err)
		}
		if got := instance.Connector(app, "email", fixture.purpose); got != fixture.want {
			t.Fatalf("connector for %s with %s = %q, want %q", fixture.purpose, fixture.application, got, fixture.want)
		}
	}
}
