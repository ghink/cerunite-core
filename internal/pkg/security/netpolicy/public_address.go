// Package netpolicy 对网络边界的公共单播地址进行分类
package netpolicy

import "net/netip"

// specialPurpose 列出 IANA 的专用 IPv4 地址范围以及位于全球 IPv6 单播空间内的地址范围
var specialPurpose = parsePrefixes(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
	"192.0.0.0/24", "192.0.2.0/24", "192.31.196.0/24", "192.52.193.0/24", "192.88.99.0/24", "192.168.0.0/16",
	"192.175.48.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
	"2001::/23", "2001:db8::/32", "2002::/16", "2620:4f:8000::/48", "3fff::/20",
)

// globalUnicast 这是唯一一个分配公共地址的 IPv6 空间
var globalUnicast = netip.MustParsePrefix("2000::/3")

// parsePrefixes 将源代码中定义的 CIDR 范围字面量转换为前缀
func parsePrefixes(values ...string) []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		prefixes = append(prefixes, netip.MustParsePrefix(value))
	}
	return prefixes
}

// PublicAddress 报告一个地址是否属于每个专用范围之外的普通公共单播空间
func PublicAddress(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if ip.Is6() && !globalUnicast.Contains(ip) {
		return false
	}

	for _, prefix := range specialPurpose {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}
