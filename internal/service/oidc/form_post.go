package oidc

import (
	"bytes"
	"html/template"
	"net/url"
	"slices"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"go.gh.ink/toolbox/data"
)

var authorisationForm = template.Must(template.New("authorisation-response").Parse(
	data.StrConcat(
		`<!doctype html><html lang="{{.Lang}}"><head><meta charset="utf-8"><title>{{.Title}}</title></head><body>`,
		`<form id="authorisation-response" method="post" action="{{.Callback}}">`,
		`{{range .Fields}}<input type="hidden" name="{{.Name}}" value="{{.Value}}">{{end}}`,
		`<button type="submit">{{.Title}}</button></form>`,
		`<script nonce="{{.Nonce}}">document.getElementById('authorisation-response').submit()</script></body></html>`,
	),
))

type formPostField struct{ Name, Value string }

// formPostDocument 包含转义格式标记及其安全标头
type formPostDocument struct {
	body   []byte
	locale string
	policy string
}

// encodeFormPost 构建自动提交的授权响应，并包含手动回退选项
func encodeFormPost(callback, locale string, parameters url.Values) (*formPostDocument, error) {
	nonce := security.Token()
	fields := make([]formPostField, 0, 7)

	// 只把协议允许的响应字段放入回调表单，返回页面时再单独约束脚本执行
	for _, name := range []string{"code", "error", "error_description", "error_uri", "state", "session_state", "iss"} {
		if _, exists := parameters[name]; exists {
			fields = append(fields, formPostField{name, parameters.Get(name)})
		}
	}
	lang := i18n.Text(locale, "zh-CN", "en")
	view := struct {
		Callback, Lang, Title, Nonce string
		Fields                       []formPostField
	}{callback, lang, i18n.Text(locale, "返回应用", "Continue to application"), nonce, fields}
	var body bytes.Buffer
	if err := authorisationForm.Execute(&body, view); err != nil {
		return nil, apperrors.WithContext(apperrors.WithCause(apperrors.ErrInternal, err), "oidc.form_post.encode")
	}
	policy := data.StrConcat("default-src 'none'; script-src 'nonce-", nonce, "'; base-uri 'none'; frame-ancestors 'none'")
	return &formPostDocument{body: body.Bytes(), locale: lang, policy: policy}, nil
}

// setHeaders 应用表单响应的传输层和浏览器安全标头
func (d *formPostDocument) setHeaders(set func(string, string)) {
	set("Content-Type", "text/html; charset=utf-8")
	set("Cache-Control", "no-store")
	set("Content-Language", d.locale)
	set("Content-Security-Policy", d.policy)
	set("Referrer-Policy", "no-referrer")
}

// RenderFormPost 返回转义的授权标记，并应用其安全标头
func RenderFormPost(callback, locale string, parameters url.Values, setHeader func(string, string)) ([]byte, error) {
	document, err := encodeFormPost(callback, locale, parameters)
	if err != nil {
		return nil, err
	}
	document.setHeaders(setHeader)
	return document.body, nil
}

// matchesProtocolCallback 验证协议重定向是否针对已注册的回调
func matchesProtocolCallback(base, location *url.URL) bool {
	if base == nil || location == nil || location.Scheme != base.Scheme || location.Host != base.Host ||
		location.EscapedPath() != base.EscapedPath() || location.Fragment != base.Fragment || location.User != nil {
		return false
	}

	// 匹配已注册的回调的非协议查询参数
	query := location.Query()
	for key, values := range base.Query() {
		if slices.Contains([]string{"error", "error_description", "error_uri", "state", "session_state"}, key) {
			continue
		}
		if !slices.Equal(values, query[key]) {
			return false
		}
	}
	return true
}
