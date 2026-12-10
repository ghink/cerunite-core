package oidc

import (
	"bytes"
	"net/http/httptest"
	"testing"
)

// TestProtocolFailureClassification 验证协议失败分类
func TestProtocolFailureClassification(t *testing.T) {
	for _, tc := range []struct {
		name, location, body, want string
		status                     int
	}{
		{"query", "https://app.example/cb?error=login_required&state=secret-state", "", "login_required", 302},
		{"fragment", "https://app.example/cb#error=access_denied", "", "access_denied", 302},
		{"form post", "", `<form method="post"><input value="consent_required" name="error" type="hidden"><input name="state" value="private"></form>`,
			"consent_required", 200},
		{"escaped arbitrary error", "", `<input type="hidden" name="error" value="secret&amp;private">`, "protocol_error", 200},
		{"success form", "", `<input type="hidden" name="code" value="authorisation-secret">`, "", 200},
		{"script is not markup", "", `<script>const a = '<input type="hidden" name="error" value="login_required">'</script>`, "", 200},
		{"literal text", "", `error=login_required`, "", 200},
		{"HTTP error", "", "invalid interaction", "http_error", 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			w := &protocolResponse{ResponseWriter: recorder, status: 200, inspectForm: true}

			if tc.location != "" {
				w.Header().Set("Location", tc.location)
			}
			w.WriteHeader(tc.status)
			// 响应可以以任意的分割写入方式到达
			for _, p := range []byte(tc.body) {
				if _, e := w.Write([]byte{p}); e != nil {
					t.Fatal(e)
				}
			}
			if reason := w.failureReason(); reason != tc.want {
				t.Fatalf("got %q want %q", reason, tc.want)
			}
			if recorder.Body.String() != tc.body || recorder.Code != tc.status {
				t.Fatal("audit modified protocol response")
			}
		})
	}
}

// TestProtocolResponseBoundsAndHeaders 验证协议响应边界和标头
func TestProtocolResponseBoundsAndHeaders(t *testing.T) {
	w := &protocolResponse{ResponseWriter: httptest.NewRecorder(), status: 200, inspectForm: true}
	p := bytes.Repeat([]byte("x"), 1<<20)
	if n, e := w.Write(p); e != nil || n != len(p) {
		t.Fatal(n, e)
	}
	w.WriteHeader(500) // net/http 忽略了第二个最后的标头
	if len(w.formPrefix) != 32768 || w.status != 200 {
		t.Fatal("unbounded inspection or incorrect response status")
	}
	w = &protocolResponse{ResponseWriter: httptest.NewRecorder(), status: 200}
	w.Write([]byte(`{"access_token":"never-copy"}`))
	if len(w.formPrefix) != 0 {
		t.Fatal("token response copied")
	}
}
