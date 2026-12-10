package i18n

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"go.gh.ink/toolbox/xfmt"
)

// TestNegotiationAndContext 验证协商和上下文
func TestNegotiationAndContext(t *testing.T) {
	for _, tt := range []struct{ header, fallback, want string }{
		{"en-US,en;q=0.8,zh-CN;q=0.5", Chinese, English},
		{"en;q=0.1,zh-Hans;q=0.9", English, Chinese},
		{"en;q=0,zh-CN;q=0.2", English, Chinese},
		{"fr,de;q=0.5", English, English},
		{"en;q=NaN,zh-CN;q=0.5", English, Chinese},
		{"en;q=2", Chinese, Chinese},
		{strings.Repeat("x", 1025), English, English},
		{"", English, English},
	} {
		if got := Negotiate(tt.header, tt.fallback); got != tt.want {
			t.Errorf("%q: got %q, want %q", tt.header, got, tt.want)
		}
	}
	if got := Locale(WithLocale(context.Background(), "en-GB"), Chinese); got != English {
		t.Fatal(got)
	}
	if got := Locale(context.Background(), English); got != English {
		t.Fatal(got)
	}
}

// TestErrorTranslationsUseFaultCodes 通过错误代码和 HTTP 状态键在两种语言中验证查找操作
func TestErrorTranslationsUseFaultCodes(t *testing.T) {
	for _, tt := range []struct{ locale, key, want string }{
		{English, apperrors.ErrUsernameTaken.Code(), "Username is already in use"},
		{Chinese, apperrors.ErrAuthenticationDenied.Code(), "身份验证失败"},
		{Chinese, "http_400", "请求无效"},
		{English, "internal_error", "Internal server error"},
		{English, "unknown_key", "unknown_key"},
		{English, apperrors.ErrUsernameTaken.Error(), apperrors.ErrUsernameTaken.Error()},
	} {
		if got := Error(tt.locale, tt.key); got != tt.want {
			t.Errorf("%q => %q, want %q", tt.key, got, tt.want)
		}
	}

	if _, found := Translation(English, "unknown_key"); found {
		t.Fatal("missing key reported as translated")
	}
}

// TestPublicErrorCatalogueCoverage 验证目录能够翻译所有可识别的错误，不会遗漏任何无法处理的错误
func TestPublicErrorCatalogueCoverage(t *testing.T) {
	reachable := map[string]bool{"internal_error": true}

	for _, fault := range apperrors.Faults() {
		if !fault.Public() {
			continue
		}

		reachable[fault.Code()] = true

		for _, locale := range []string{Chinese, English} {
			if text, found := Translation(locale, fault.Code()); !found || text == fault.Code() {
				t.Errorf("public fault %q has no %s translation", fault.Code(), locale)
			}
		}
	}

	for _, key := range Keys() {
		status, err := strconv.Atoi(strings.TrimPrefix(key, "http_"))
		httpFallback := err == nil && status >= 400 && http.StatusText(status) != "" && key == xfmt.Sprintf("http_%d", status)
		if !reachable[key] && !httpFallback {
			t.Errorf("catalogue entry %q matches no public fault or HTTP failure status", key)
		}
	}
}

// TestPolicyFailuresHaveTranslations 验证不同接口语言所使用的公共策略是否存在差异
func TestPolicyFailuresHaveTranslations(t *testing.T) {
	translated := 0

	for _, fault := range apperrors.Faults() {
		prefix := strings.HasPrefix(fault.Code(), "password_") || strings.HasPrefix(fault.Code(), "profile_")

		if !prefix || !fault.Public() {
			continue
		}

		translated++
		zh, en := Error(Chinese, fault.Code()), Error(English, fault.Code())

		if zh == fault.Code() || en == fault.Code() || zh == en {
			t.Fatalf("missing policy translation for %s", fault.Code())
		}
	}

	if translated < 10 {
		t.Fatalf("only %d policy faults were checked", translated)
	}
}
