// Package oidcscope 定义该实例支持的 OpenID Connect 作用域
package oidcscope

import "slices"

// identityScopes 列出无需刷新授权即可使用的权限范围
var identityScopes = []string{"openid", "profile", "email", "phone", "address"}

// Supported 返回请求授权个人资料可用的作用域
func Supported(refresh bool) []string {
	list := slices.Clone(identityScopes)
	if refresh {
		list = append(list, "offline_access")
	}
	return list
}

// Valid 报告请求的授权个人资料是否支持某个作用域
func Valid(value string, refresh bool) bool {
	return slices.Contains(identityScopes, value) || (refresh && value == "offline_access")
}
