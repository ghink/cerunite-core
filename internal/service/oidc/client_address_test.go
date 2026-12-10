package oidc

import (
	"net/http/httptest"
	"testing"
)

// TestProtocolClientAddressUsesTrustedContext 检查桥接地址优先于原始转发标头
func TestProtocolClientAddressUsesTrustedContext(t *testing.T) {
	for _, tc := range []struct{ peer, validated, want string }{
		{"192.0.2.1:443", "203.0.113.9", "203.0.113.9"},
		{"192.0.2.1:443", "2001:db8::1", "2001:db8::1"},
		{"192.0.2.1:443", "", "192.0.2.1"},
		{"[2001:db8::2]:443", "", "2001:db8::2"},
	} {
		request := httptest.NewRequest("POST", "/oauth/token", nil)
		request.RemoteAddr = tc.peer
		request.Header.Set("X-Forwarded-For", "forged, 198.51.100.4")
		if tc.validated != "" {
			request = request.WithContext(WithClientAddress(request.Context(), tc.validated))
		}
		if got := clientAddress(request); got != tc.want {
			t.Fatalf("got %q, want %q", got, tc.want)
		}
	}
}

// TestUnknownProtocolPathDoesNotLoadProvider 验证路径是否不匹配，并在未初始化协议依赖关系的情况下返回
func TestUnknownProtocolPathDoesNotLoadProvider(t *testing.T) {
	response := httptest.NewRecorder()
	Handler().ServeHTTP(response, httptest.NewRequest("GET", "/random-probe", nil))
	if response.Code != 404 {
		t.Fatal("unknown path did not return 404", response.Code)
	}
}
