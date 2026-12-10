package redirect

import (
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"go.gh.ink/toolbox/data"
	"golang.org/x/net/idna"
)

// Origin 为浏览器来源匹配对 HTTP 回调来源进行规范化处理
func Origin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", apperrors.WithCause(apperrors.ErrCallbackOriginInvalid, err)
	}
	if u.User != nil || u.Hostname() == "" || u.Scheme != "https" && u.Scheme != "http" {
		return "", apperrors.ErrCallbackOriginInvalid
	}

	// 将 IP 字面量或国际域名规范化
	host := strings.ToLower(u.Hostname())
	if address, e := netip.ParseAddr(host); e == nil {
		if address.Zone() != "" {
			return "", apperrors.ErrCallbackOriginInvalid
		}
		host = address.String()
	} else {
		host, err = idna.Lookup.ToASCII(host)
		if err != nil {
			return "", apperrors.WithCause(apperrors.ErrCallbackOriginInvalid, err)
		}
		for _, r := range host {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-') {
				return "", apperrors.ErrCallbackOriginInvalid
			}
		}
	}

	// 仅保留能够区分来源和方案的端口，默认情况下不保留其他端口
	port := u.Port()
	if port != "" {
		n, e := strconv.Atoi(port)
		if e != nil || n < 1 || n > 65535 {
			return "", apperrors.ErrCallbackPortInvalid
		}
		if u.Scheme == "https" && n == 443 || u.Scheme == "http" && n == 80 {
			port = ""
		} else {
			port = strconv.Itoa(n)
		}
	}
	if port != "" {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		host = data.StrConcat("[", host, "]")
	}
	return data.StrConcat(u.Scheme, "://", host), nil
}
