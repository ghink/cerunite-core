// Package deliveryhttp 验证受限制的出站通知的 DNS 地址
package deliveryhttp

import (
	"context"
	"net"
	"net/http"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// resolveHost 查询每个出站目标主机的地址
var resolveHost = net.DefaultResolver.LookupIPAddr

// Client 构建一个忽略代理服务器、拒绝重定向并仅拨打已验证地址的 HTTP 客户端
func Client() *http.Client {
	return &http.Client{
		Timeout:       8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true, DialContext: DialContext},
	}
}

// DialContext 解决并连接到允许的外发目的地
func DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, e := net.SplitHostPort(address)
	if e != nil {
		return nil, e
	}
	ips, e := verifiedAddresses(ctx, host)
	if e != nil {
		return nil, e
	}

	// 用已验证的 IP 和原端口建立连接，这一步直接拨号到选定地址
	var last error
	for _, ip := range ips {
		conn, e := (&net.Dialer{Timeout: 4 * time.Second}).DialContext(ctx, network, net.JoinHostPort(ip.IP.String(), port))
		if e == nil {
			return conn, nil
		}
		last = e
	}
	return nil, last
}

// verifiedAddresses 解决一个主机问题，并要求每个返回的地址都通过投递策略的验证
func verifiedAddresses(ctx context.Context, host string) ([]net.IPAddr, error) {
	ips, e := resolveHost(ctx, host)
	if e != nil {
		return nil, apperrors.WithContext(apperrors.WithCause(apperrors.ErrDeliveryResolution, e), "delivery.resolve")
	}
	if len(ips) == 0 {
		return nil, apperrors.WithContext(apperrors.ErrDeliveryResolution, "delivery.resolve")
	}

	for _, ip := range ips {
		if ip.Zone != "" || !Permitted(ip.IP) {
			return nil, apperrors.WithContext(apperrors.ErrDeliveryAddress, "delivery.address")
		}
	}
	return ips, nil
}
