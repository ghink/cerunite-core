package oidc

import (
	"bytes"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"go.gh.ink/toolbox/data"
	"golang.org/x/net/html"
)

// TestFormPostResponseSecurity 验证自动提交、手动回退以及转义协议字段
func TestFormPostResponseSecurity(t *testing.T) {
	for _, parameters := range []url.Values{
		{"error": {"access_denied"}, "state": {`"><script>private</script>`}},
		{"code": {"code-value"}, "state": {""}, "iss": {"https://issuer.example"}},
	} {
		document, err := encodeFormPost("https://app.example/callback?tenant=fixed", "en", parameters)
		if err != nil {
			t.Fatal(err)
		}
		body := string(document.body)
		if !strings.Contains(body, "document.getElementById('authorisation-response').submit()") || !strings.Contains(body,
			`<button type="submit">Continue to application</button>`) || strings.Contains(body, `<script>private</script>`) {
			t.Fatal("missing automatic submission, fallback or escaping", body)
		}
		fields, nonce := url.Values{}, ""

		// 从生成的 HTML 中读取表单实际提交的字段
		parser := html.NewTokenizer(bytes.NewReader(document.body))

		for {
			kind := parser.Next()
			if kind == html.ErrorToken {
				break
			}
			if kind != html.StartTagToken && kind != html.SelfClosingTagToken {
				continue
			}
			tag := parser.Token()
			attributes := map[string]string{}
			for _, attribute := range tag.Attr {
				attributes[attribute.Key] = attribute.Val
			}

			if tag.Data == "input" {
				fields.Add(attributes["name"], attributes["value"])
			}
			if tag.Data == "script" {
				nonce = attributes["nonce"]
			}
		}
		if fields.Encode() != parameters.Encode() || len(nonce) != 43 || !strings.Contains(document.policy, data.StrConcat("'nonce-", nonce, "'")) {
			t.Fatal("form fields or nonce changed", fields, nonce)
		}
	}
}

// TestFormPostErrorRedirectBoundary 将仅错误重定向转换为已注册的回调，以生成表单响应
func TestFormPostErrorRedirectBoundary(t *testing.T) {
	callback, _ := url.Parse("https://app.example/callback?tenant=fixed")
	for _, tc := range []struct {
		location string
		convert  bool
	}{
		{"https://app.example/callback?tenant=fixed&error=login_required&state=%22%3E%3Cscript%3E", true},
		{"https://evil.example/callback?tenant=fixed&error=login_required", false},
		{"https://app.example/other?tenant=fixed&error=login_required", false},
		{"https://app.example/callback?tenant=changed&error=login_required", false},
		{"https://app.example/callback?tenant=fixed&code=successful-code", false},
	} {
		rec := httptest.NewRecorder()
		w := &protocolResponse{ResponseWriter: rec, formPost: &protocolFormPost{callback: callback}}
		w.Header().Set("Location", tc.location)
		w.WriteHeader(302)
		w.Write([]byte("original redirect body"))

		if tc.convert {
			if rec.Code != 200 || rec.Header().Get("Location") != "" || rec.Header().Get("Cache-Control") != "no-store" ||
				!strings.Contains(rec.Body.String(), `name="error" value="login_required"`) {
				t.Fatal("error form not generated", rec)
			}
			if strings.Contains(rec.Body.String(), "<script>") || strings.Contains(rec.Body.String(), "original redirect body") {
				t.Fatal("unescaped state or duplicate body")
			}
		} else if rec.Code != 302 || rec.Header().Get("Location") != tc.location || rec.Body.String() != "original redirect body" {
			t.Fatal("unregistered or successful redirect was modified")
		}
	}
}

// TestFormPostLanguageDoesNotChangeProtocolFields 验证表单回传页面的语言选择不改变协议字段
func TestFormPostLanguageDoesNotChangeProtocolFields(t *testing.T) {
	callback, _ := url.Parse("https://app.example/callback")
	for _, locale := range []string{"zh-CN", "en"} {
		rec := httptest.NewRecorder()
		w := &protocolResponse{ResponseWriter: rec, formPost: &protocolFormPost{callback: callback, locale: locale}}
		w.Header().Set("Location", "https://app.example/callback?error=login_required&state=opaque")
		w.WriteHeader(302)
		if !strings.Contains(rec.Body.String(), data.StrConcat(`lang="`, locale, `"`)) || rec.Header().Get("Content-Language") != locale ||
			!strings.Contains(rec.Body.String(), `name="state" value="opaque"`) {
			t.Fatal(rec.Body.String())
		}
		if locale == "zh-CN" && !strings.Contains(rec.Body.String(), "返回应用") {
			t.Fatal(rec.Body.String())
		}
		if locale == "en" && !strings.Contains(rec.Body.String(), "Continue to application") {
			t.Fatal(rec.Body.String())
		}
	}
}
