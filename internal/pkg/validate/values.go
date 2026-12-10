// Package validate 验证显示名称、HTTPS 地址和回环主机
package validate

import (
	"net"
	"net/url"
	"strings"
	"unicode/utf8"
)

// DisplayName 在去除周围的空白字符后，检查有界显示名称
func DisplayName(value string, allowEmpty bool) bool {
	value = strings.TrimSpace(value)
	return (allowEmpty || value != "") && utf8.RuneCountInString(value) <= 80
}

// PublicHTTPSURL 验证公共 HTTPS 地址的长度和权限
func PublicHTTPSURL(value string, maximum int) bool {
	if len(value) > maximum {
		return false
	}
	parsed, err := url.Parse(value)
	return err == nil && parsed.Scheme == "https" && parsed.Hostname() != "" && parsed.User == nil
}

// LoopbackHost 为本地开发识别回环名称和 IP 地址
func LoopbackHost(host string) bool {
	ip := net.ParseIP(host)
	return strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback()
}
