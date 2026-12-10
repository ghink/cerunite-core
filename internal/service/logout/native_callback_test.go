package logout

import "testing"

// TestPrivateLogoutCallback 保留已注册的私有方案和完整目标信息
func TestPrivateLogoutCallback(t *testing.T) {
	registered := []string{"com.example.app:/logout?fixed=one"}

	if !CallbackMatches("com.example.app:/logout?fixed=one&state=return", registered) {
		t.Fatal("private logout callback lost its optional state")
	}

	for _, raw := range []string{
		"com.other.app:/logout?fixed=one&state=return", "com.example.app://host/logout?fixed=one",
		"javascript:/logout?fixed=one", "file:/logout?fixed=one", "https://example.test/logout?fixed=one",
		"com.example.app:/other?fixed=one", "com.example.app:/logout?fixed=two", "com.example.app:/logout?fixed=one#fragment",
	} {
		if CallbackMatches(raw, registered) {
			t.Fatal("logout accepted a different private destination")
		}
	}

	if CallbackMatches("http://127.0.0.1:45000/logout", []string{"http://127.0.0.1:4000/logout"}) {
		t.Fatal("logout borrowed the authorisation port exception")
	}
}
