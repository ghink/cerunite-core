// Package redirect 验证已注册的应用回调
package redirect

import (
	"net/url"
	"slices"
	"strconv"
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/validate"
	"go.gh.ink/toolbox/data"
)

// Valid 验证回调语法和允许的应用传输层
func Valid(raw string, native, development bool) bool {
	u, ok := parse(raw)

	if !ok {
		return false
	}

	if u.Scheme == "https" {
		return u.Hostname() != "" && validPort(u)
	}

	if u.Scheme == "http" {
		return validPort(u) && (native && loopback(u) ||
			!native && development && validate.LoopbackHost(u.Hostname()))
	}

	return native && privateScheme(u.Scheme) && u.Host == "" &&
		strings.HasPrefix(u.Path, "/") && !strings.HasPrefix(raw, data.StrConcat(u.Scheme, "://"))
}

// parse 拒绝模糊或非层次化的回调语法
func parse(raw string) (*url.URL, bool) {
	if raw == "" || len(raw) > 2048 || strings.ContainsAny(raw, "\\*#") {
		return nil, false
	}

	for _, r := range raw {
		if r < 0x21 || r > 0x7e {
			return nil, false
		}
	}

	u, err := url.Parse(raw)

	if err != nil || u.Scheme == "" || u.Opaque != "" || u.User != nil || u.Fragment != "" ||
		!strings.HasPrefix(raw, data.StrConcat(u.Scheme, ":")) {
		return nil, false
	}

	return u, true
}

// validPort 检查可选的显式网络端口
func validPort(u *url.URL) bool {
	if strings.HasSuffix(u.Host, ":") {
		return false
	}

	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		return err == nil && n > 0 && n <= 65535
	}

	return true
}

// privateScheme 需要基于域的应用方案
func privateScheme(scheme string) bool {
	labels := strings.Split(scheme, ".")

	if len(labels) < 2 {
		return false
	}

	for _, label := range labels {
		if label == "" || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}

		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}

	return true
}

// loopback 识别明确的 HTTP 回环字面量
func loopback(u *url.URL) bool {
	return u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "::1")
}

// ValidResponseQuery 检查授权回调的固定查询中响应字段的冲突情况
func ValidResponseQuery(address string) bool {
	return validFixedQuery(address, "state", "code", "error", "error_description", "error_uri", "iss", "session_state")
}

// ValidLogoutQuery 为已注册的注销回调保留返回的状态
func ValidLogoutQuery(address string) bool {
	return validFixedQuery(address, "state")
}

// validFixedQuery 验证查询语法并拒绝保留的响应参数
func validFixedQuery(address string, reserved ...string) bool {
	_, raw, hasQuery := strings.Cut(address, "?")
	if !hasQuery {
		return true
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return false
	}
	return !slices.ContainsFunc(reserved, values.Has)
}

// ResponseLocation 在不重写已注册的查询参数的情况下，添加签发方的响应
func ResponseLocation(address string, parameters url.Values) (string, error) {
	target, err := url.Parse(address)
	if err != nil || !target.IsAbs() || target.Opaque != "" || target.User != nil || strings.ContainsAny(address, "\\#") || !ValidResponseQuery(address) {
		return "", apperrors.WithContext(apperrors.ErrApplicationCallbackRemoved, "oidc.callback.query")
	}
	if fields := parameters.Encode(); fields != "" {
		if target.RawQuery != "" {
			fields = strings.Join([]string{target.RawQuery, fields}, "&")
		}
		target.RawQuery = fields
	}
	return target.String(), nil
}

// Matches 检查响应字段，并仅允许原生回环端口与注册信息存在差异
func Matches(registered []string, candidate string, native bool) bool {
	if !ValidResponseQuery(candidate) {
		return false
	}
	if !native {
		return slices.Contains(registered, candidate)
	}

	if !Valid(candidate, true, false) {
		return false
	}

	got, _ := url.Parse(candidate)

	// 原生客户端可在回环地址上使用运行时端口，其余地址部分仍须与登记值匹配
	for _, raw := range registered {
		if raw == candidate {
			return true
		}

		want, ok := parse(raw)

		if ok && Valid(raw, true, false) && loopback(want) && loopback(got) && withoutPort(raw, want) == withoutPort(candidate, got) {
			return true
		}
	}

	return false
}

// withoutPort 仅移除字面权限端口，同时保留所有其他 URI 字节
func withoutPort(raw string, u *url.URL) string {
	start := len(u.Scheme) + 3
	host := strings.TrimSuffix(u.Host, data.StrConcat(":", u.Port()))
	return data.StrConcat(raw[:start], host, raw[start+len(u.Host):])
}
