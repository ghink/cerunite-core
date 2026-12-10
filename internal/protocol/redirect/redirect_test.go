package redirect

import (
	"net/url"
	"testing"

	"go.gh.ink/toolbox/data"
)

// TestFixedBrowserCallback 保留已注册 HTTPS 回调的固定查询
func TestFixedBrowserCallback(t *testing.T) {
	const registered = "https://app.example.test/callback?tenant=blue%20sky&tag=first&tag=second"
	if !Valid(registered, false, false) || !Matches([]string{registered}, registered, false) ||
		Matches([]string{registered}, "https://app.example.test/callback?tenant=red", false) {
		t.Fatal("fixed browser callback did not retain its registered parameters")
	}
	target, err := ResponseLocation(registered, url.Values{"state": {"a b"}})
	if err != nil || target != data.StrConcat(registered, "&state=a+b") {
		t.Fatal("response rewrote the registered query", target, err)
	}
	if _, err := ResponseLocation(data.StrConcat(registered, "&state=fixed"), url.Values{"state": {"response"}}); err == nil {
		t.Fatal("response accepted a conflicting registered query")
	}
}

// TestBrowserCallbackOrigin 匹配允许 IPv6 回调的浏览器来源
func TestBrowserCallbackOrigin(t *testing.T) {
	const callback = "https://[2001:0db8:0000:0000:0000:0000:0000:0001]:443/callback"
	if !Valid(callback, false, false) {
		t.Fatal("IPv6 callback could not be registered")
	}
	if origin, err := Origin(callback); err != nil || origin != "https://[2001:db8::1]" {
		t.Fatal("IPv6 callback origin did not match the browser origin", origin, err)
	}
}

// TestNativeRegistration 验证原生传输方式，但不允许使用可执行的或远程的 HTTP 方案
func TestNativeRegistration(t *testing.T) {
	for _, raw := range []string{
		"https://app.example.test/callback", "http://127.0.0.1/callback", "http://127.0.0.1:65535/callback?fixed=one",
		"http://[::1]:45000/callback", "com.example.app:/oauth/callback", "com.example.app:/oauth/callback?fixed=one",
	} {
		t.Run(raw, func(t *testing.T) {
			if !Valid(raw, true, false) {
				t.Fatal("native registration rejected a permitted callback")
			}
		})
	}

	for _, raw := range []string{
		"http://localhost/callback", "http://127.0.0.2/callback", "http://192.0.2.1/callback", "http://example.test/callback",
		"http://127.0.0.1.example.test/callback", "http://127.0.0.1@evil.example/callback", "http://[::1%25zone]/callback",
		"http://127.0.0.1:0/callback", "http://127.0.0.1:65536/callback", "http://127.0.0.1:/callback",
		"http://127.0.0.1:word/callback", "http://127.0.0.1/callback#", "http://127.0.0.1/callback#fragment",
		"javascript:alert(1)", "data:text/html,hello", "file:///tmp/callback", "example:/callback",
		"com..app:/callback", "com.example.app:opaque", "com.example.app://callback", "com.example.app:///callback",
		"com.example.app:/call back", "com.example.app:/callback\r\n", "com.example.app:/callback*", "com.example.app:/call\\back",
		"//example.test/callback", "https://user@example.test/callback", "https://example.test:99999/callback",
	} {
		t.Run(raw, func(t *testing.T) {
			if Valid(raw, true, false) || Valid(raw, true, true) {
				t.Fatal("native registration accepted a forbidden callback")
			}
		})
	}
}

// TestLoopbackPortMatching 保留所有已注册的 URI 组件，但不包括原生 HTTP 端口
func TestLoopbackPortMatching(t *testing.T) {
	registered := []string{"http://127.0.0.1:4000/call%2Fback?fixed=a%20b", "http://[::1]/callback", "com.example.app:/callback"}

	for _, candidate := range []string{"http://127.0.0.1:45555/call%2Fback?fixed=a%20b", "http://[::1]:45555/callback", "com.example.app:/callback"} {
		if !Matches(registered, candidate, true) {
			t.Fatal("registered native destination did not match")
		}
	}

	for _, candidate := range []string{
		"http://localhost:45555/call%2Fback?fixed=a%20b", "http://127.0.0.2:45555/call%2Fback?fixed=a%20b",
		"http://127.0.0.1:45555/call/back?fixed=a%20b", "http://127.0.0.1:45555/call%2fback?fixed=a%20b",
		"http://127.0.0.1:45555/call%2Fback?fixed=a+b", "http://127.0.0.1:45555/call%2Fback?fixed=a%20b&extra=1",
		"https://127.0.0.1:45555/call%2Fback?fixed=a%20b", "http://[::1]:45555/call%2Fback?fixed=a%20b",
		"http://user@127.0.0.1:45555/call%2Fback?fixed=a%20b", "http://127.0.0.1:65536/call%2Fback?fixed=a%20b",
		"http://[::1]:45555/callback#", "com.other.app:/callback", "com.example.app:/callback?extra=1",
	} {
		if Matches(registered, candidate, true) {
			t.Fatal("native port matching changed another callback component")
		}
	}

	if Matches(registered, "http://[::1]:45555/callback", false) ||
		Matches([]string{"https://127.0.0.1:4000/callback"}, "https://127.0.0.1:45555/callback", true) {
		t.Fatal("native HTTP port exception escaped its transport or application category")
	}
}

// TestWebRegistrationPreservesTransportPolicy 将现有的开发异常限制在当地 HTTP 范围内
func TestWebRegistrationPreservesTransportPolicy(t *testing.T) {
	for _, development := range []bool{false, true} {
		if !Valid("https://app.example.test/callback", false, development) ||
			Valid("com.example.app:/callback", false, development) || Valid("http://remote.example.test/callback", false, development) {
			t.Fatal("web callback transport policy changed")
		}

		for _, raw := range []string{"http://localhost:4000/callback", "http://127.0.0.1:4000/callback", "http://[::1]:4000/callback"} {
			if Valid(raw, false, development) != development {
				t.Fatal("local web development exception changed")
			}
		}
	}
}
