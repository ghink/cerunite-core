package deliveryhttp

import (
	"net"
	"net/netip"
	"slices"
	"sync/atomic"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security/netpolicy"
)

// translatedIPv4 这是著名的 NAT64 前缀，其最后 32 位嵌入了一个 IPv4 地址
var translatedIPv4 = netip.MustParsePrefix("64:ff9b::/96")

// PermittedAddress 通过特殊用途表和配置的例外情况，验证一个出站地址
func PermittedAddress(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	cfg := config.Get()
	if cfg.Development && ip.IsLoopback() {
		return true
	}

	// 先应用部署者明确配置的例外，再查内置地址表
	for _, prefix := range allowedPrefixes(cfg.Delivery.AllowedCIDRs) {
		if prefix.Contains(ip) {
			return true
		}
	}
	return netpolicy.PublicAddress(embeddedIPv4(ip))
}

// Permitted 验证一个出站地址是否符合配置的投递策略
func Permitted(ip net.IP) bool {
	address, ok := netip.AddrFromSlice(ip)
	return ok && PermittedAddress(address)
}

// embeddedIPv4 返回一个著名的 NAT64 地址所携带的 IPv4 地址，或者直接返回该地址本身
func embeddedIPv4(ip netip.Addr) netip.Addr {
	if !translatedIPv4.Contains(ip) {
		return ip
	}
	raw := ip.As16()
	return netip.AddrFrom4([4]byte(raw[12:]))
}

// allowedSnapshot 将配置好的异常字面量与其解析后的前缀进行配对
type allowedSnapshot struct {
	literals []string
	prefixes []netip.Prefix
}

// allowedCache 保留从最近看到的配置中解析出的例外情况
var allowedCache atomic.Pointer[allowedSnapshot]

// allowedPrefixes 返回解析后的异常信息，仅在配置的字面值发生变化时重新解析
func allowedPrefixes(literals []string) []netip.Prefix {
	if len(literals) == 0 {
		return nil
	}
	if cached := allowedCache.Load(); cached != nil && slices.Equal(cached.literals, literals) {
		return cached.prefixes
	}

	next := &allowedSnapshot{literals: slices.Clone(literals)}
	for _, literal := range literals {
		if prefix, ok := exceptionPrefix(literal); ok {
			next.prefixes = append(next.prefixes, prefix)
		}
	}
	allowedCache.Store(next)
	return next.prefixes
}

// exceptionPrefix 解析一个配置的 CIDR，并将一个 IPv4 映射的网络转换为其 IPv4 形式
func exceptionPrefix(literal string) (netip.Prefix, bool) {
	_, network, err := net.ParseCIDR(literal)
	if err != nil {
		return netip.Prefix{}, false
	}
	ones, bits := network.Mask.Size()

	if v4 := network.IP.To4(); v4 != nil {
		if bits == 8*net.IPv6len {
			ones -= 8 * (net.IPv6len - net.IPv4len)
		}
		return netip.PrefixFrom(netip.AddrFrom4([4]byte(v4)), ones), ones >= 0
	}
	address, ok := netip.AddrFromSlice(network.IP)
	return netip.PrefixFrom(address, ones), ok
}
