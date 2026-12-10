package admin

import (
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"go.gh.ink/toolbox/data"
)

// TestNativeClientBasics 在验证合并后的回调字段之前，先应用传入的类别
func TestNativeClientBasics(t *testing.T) {
	native, spa := "native", "spa"
	client := model.Client{Name: "Native application", Kind: "public", ApplicationType: "spa"}
	request := ApplicationInput{ApplicationType: &native, Redirects: []string{"com.example.app:/callback"},
		LogoutRedirects: []string{"http://[::1]:4000/logout"}}

	if clientBasics(&request, &client, false) != nil || clientProfile(&request, &client) != nil {
		t.Fatal("category and native callback update was rejected")
	}

	if clientBasics(&ApplicationInput{}, &client, false) != nil {
		t.Fatal("omitted native callback or category was not retained")
	}

	if clientBasics(&ApplicationInput{ApplicationType: &spa}, &client, false) == nil {
		t.Fatal("category change retained native-only callbacks")
	}

	request = ApplicationInput{ApplicationType: &spa, Redirects: []string{"https://app.example.test/callback"}, LogoutRedirects: []string{}}

	if clientBasics(&request, &client, false) != nil || clientProfile(&request, &client) != nil {
		t.Fatal("category and HTTPS callback replacement was rejected")
	}

	for _, category := range []string{"traditional_web", "spa", "wechat_mini", "alipay_mini"} {
		client.ApplicationType = category

		if clientBasics(&ApplicationInput{Redirects: []string{"com.example.app:/callback"}}, &client, false) == nil {
			t.Fatal("another application category accepted a private callback")
		}
	}
}

// TestNativeCallbackLimits 保留集合边界，并将通知端点限制为 HTTP
func TestNativeCallbackLimits(t *testing.T) {
	callback := "com.example.app:/callback"

	if validateClientURLs("redirect_uris", []string{callback, callback}, true, true, false) == nil ||
		validateClientURLs("redirect_uris", make([]string, 21), false, true, false) == nil ||
		validateClientURLs("redirect_uris", nil, true, true, false) == nil ||
		validateClientURLs("redirect_uris", []string{data.StrConcat(callback, strings.Repeat("a", 2048))}, true, true, false) == nil {
		t.Fatal("native callback registration lost its bounds")
	}

	for _, request := range []*ApplicationInput{{FrontchannelLogoutURI: &callback}, {BackchannelLogoutURI: &callback}} {
		client := model.Client{Kind: "public", ApplicationType: "native", Redirects: []string{callback}}

		if clientLogoutPolicy(request, &client, false) == nil {
			t.Fatal("native notification endpoint accepted a private callback")
		}
	}
}
