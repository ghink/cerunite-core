package cimd

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security/netpolicy"
)

// MinimumSnapshotLifetime 对已接受的应用元数据文档进行重复验证
const MinimumSnapshotLifetime = time.Minute

// Fetcher 从验证过的公共网络地址中检索有界元数据文档
type Fetcher struct {
	client *http.Client
	limit  chan struct{}
	lookup func(context.Context, string) ([]net.IPAddr, error)
	dial   func(context.Context, string, string) (net.Conn, error)
}

// Document 包含经过验证的客户端元数据及其缓存时间戳
type Document struct {
	// Metadata 包含已验证的公共客户端个人资料
	Metadata Metadata
	// FetchedAt 记录元数据请求的完成情况
	FetchedAt time.Time
	// ExpiresAt 根据响应新鲜度和最小快照生命周期来重新使用边界
	ExpiresAt time.Time
}

// NewFetcher 创建受限公共网络元数据获取器
func NewFetcher() *Fetcher {
	f := &Fetcher{
		limit:  make(chan struct{}, 16),
		lookup: net.DefaultResolver.LookupIPAddr,
		dial:   (&net.Dialer{Timeout: 4 * time.Second}).DialContext,
	}
	f.client = &http.Client{
		Timeout:       8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			Proxy: nil, DisableKeepAlives: true, DisableCompression: true,
			MaxConnsPerHost: 16, MaxResponseHeaderBytes: 16 * 1024,
			ResponseHeaderTimeout: 4 * time.Second, TLSHandshakeTimeout: 4 * time.Second,
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
			DialContext:     f.dialPublic,
		},
	}
	return f
}

// Fetch 获取并验证有界客户端元数据文档
func (f *Fetcher) Fetch(ctx context.Context, clientID string) (Document, error) {
	if _, err := Identifier(clientID); err != nil {
		return Document{}, err
	}
	if f == nil || f.client == nil || f.limit == nil {
		return Document{}, apperrors.ErrClientMetadataUnavailable
	}

	// 取得并发抓取名额后才开始远端请求，等待期间仍响应上下文取消
	select {
	case f.limit <- struct{}{}:
		defer func() { <-f.limit }()
	default:
		return Document{}, apperrors.ErrClientMetadataUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	started := time.Now()
	response, err := f.requestMetadata(ctx, clientID)
	if err != nil {
		return Document{}, err
	}
	defer response.Body.Close()
	return readMetadataResponse(response, clientID, started)
}

// requestMetadata 发送受限请求并分类传输失败
func (f *Fetcher) requestMetadata(ctx context.Context, clientID string) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, clientID, nil)
	if err != nil {
		return nil, apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.request_metadata")
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Accept-Encoding", "identity")
	request.Header.Set("User-Agent", "Cerunite-CIMD/1")

	response, err := f.client.Do(request)
	if err != nil {
		if errors.Is(err, apperrors.ErrClientMetadataAddress) {
			return nil, apperrors.ErrClientMetadataAddress
		}
		var authority x509.UnknownAuthorityError
		var certificate x509.CertificateInvalidError
		var hostname x509.HostnameError

		// 将证书校验失败与一般网络错误区分，保留元数据来源的验证结果
		if errors.As(err, &authority) || errors.As(err, &certificate) || errors.As(err, &hostname) {
			return nil, apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.request_metadata")
		}
		return nil, apperrors.ErrClientMetadataUnavailable
	}
	return response, nil
}

// readMetadataResponse 验证响应并计算其可重复使用的生命周期
func readMetadataResponse(response *http.Response, clientID string, started time.Time) (Document, error) {
	if response.StatusCode != http.StatusOK {
		if response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= 500 {
			return Document{}, apperrors.ErrClientMetadataUnavailable
		}
		return Document{}, apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.read_metadata_response")
	}
	media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))

	// 先核对内容类型、编码和大小上限，再将响应正文交给元数据解析器
	if err != nil || media != "application/json" || response.ContentLength > MaxDocumentBytes {
		return Document{}, apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.read_metadata_response")
	}
	if encoding := response.Header.Get("Content-Encoding"); encoding != "" && !strings.EqualFold(encoding, "identity") {
		return Document{}, apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.read_metadata_response")
	}

	raw, err := io.ReadAll(io.LimitReader(response.Body, MaxDocumentBytes+1))
	if err != nil {
		return Document{}, apperrors.ErrClientMetadataUnavailable
	}
	metadata, err := Parse(raw, clientID)
	if err != nil {
		return Document{}, err
	}
	now := time.Now().UTC()

	// 将 HTTP 缓存期限换算为已验证快照的有效期
	lifetime := max(MinimumSnapshotLifetime, cacheLifetime(response.Header, now, now.Sub(started)))
	return Document{Metadata: metadata, FetchedAt: now, ExpiresAt: now.Add(lifetime)}, nil
}

// dialPublic 解析并连接到已验证的公共元数据地址
func (f *Fetcher) dialPublic(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, apperrors.ErrClientMetadataAddress
	}
	ips, err := f.lookup(ctx, host)
	if err != nil || len(ips) == 0 || len(ips) > 32 {
		return nil, apperrors.ErrClientMetadataUnavailable
	}

	// 先检查解析出的所有地址均可公开访问，再依次连接这些已检查的 IP
	for _, ip := range ips {
		addr, ok := netip.AddrFromSlice(ip.IP)
		if !ok || ip.Zone != "" || !PublicAddress(addr.Unmap()) {
			return nil, apperrors.ErrClientMetadataAddress
		}
	}

	for _, ip := range ips {
		conn, err := f.dial(ctx, network, net.JoinHostPort(ip.IP.String(), port))
		if err == nil {
			return conn, nil
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, apperrors.ErrClientMetadataUnavailable
}

// PublicAddress 检查已经减少的地址策略中的 CIMD 地址策略
func PublicAddress(ip netip.Addr) bool {
	return !ip.Is4In6() && netpolicy.PublicAddress(ip)
}

// cacheLifetime 计算元数据响应的可重用 HTTP 缓存生命周期
func cacheLifetime(header http.Header, now time.Time, elapsed time.Duration) time.Duration {
	if !cacheVariantAllowed(header) {
		return 0
	}
	value, explicit, allowed := cacheAgeDirective(header)
	if !allowed {
		return 0
	}

	date, dateErr := http.ParseTime(header.Get("Date"))
	lifetime, valid := cacheFreshness(header, value, explicit, now, date, dateErr == nil)
	if !valid {
		return 0
	}

	// 从缓存寿命扣除响应已经历的时间，得到本地还可复用的时长
	age, valid := cacheResponseAge(header, now, elapsed, date, dateErr == nil)
	if !valid {
		return 0
	}
	lifetime = min(lifetime, 24*time.Hour)
	if lifetime <= age {
		return 0
	}
	return lifetime - age
}

// cacheVariantAllowed 限制缓存变化仅限于由元数据获取修复的标头
func cacheVariantAllowed(header http.Header) bool {
	for vary := range strings.SplitSeq(strings.Join(header.Values("Vary"), ","), ",") {
		vary = strings.TrimSpace(vary)
		if vary != "" && !strings.EqualFold(vary, "Accept") &&
			!strings.EqualFold(vary, "Accept-Encoding") && !strings.EqualFold(vary, "User-Agent") && !strings.EqualFold(vary, "Origin") {
			return false
		}
	}
	return true
}

// cacheAgeDirective 拒绝私有响应，并选择明确的共享缓存年龄
func cacheAgeDirective(header http.Header) (string, bool, bool) {
	directives := make(map[string]string)
	for part := range strings.SplitSeq(strings.Join(header.Values("Cache-Control"), ","), ",") {
		key, value, _ := strings.Cut(strings.TrimSpace(part), "=")
		key, value = strings.ToLower(key), strings.TrimSpace(value)
		if key == "no-store" || key == "no-cache" || key == "private" {
			return "", false, false
		}
		if key == "max-age" || key == "s-maxage" {
			if _, duplicate := directives[key]; duplicate {
				return "", false, false
			}
			directives[key] = value
		}
	}

	value, explicit := directives["s-maxage"]
	if !explicit {
		value, explicit = directives["max-age"]
	}
	return value, explicit, true
}

// cacheFreshness 解决明确的年龄、到期时间或默认的新鲜度间隔
func cacheFreshness(header http.Header, value string, explicit bool, now, date time.Time, dateValid bool) (time.Duration, bool) {
	if explicit {
		if strings.HasPrefix(value, "\"") {
			unquoted, err := strconv.Unquote(value)
			if err != nil {
				return 0, false
			}
			value = unquoted
		}
		seconds, err := strconv.ParseUint(value, 10, 31)
		return time.Duration(seconds) * time.Second, err == nil
	}

	if expires, err := http.ParseTime(header.Get("Expires")); err == nil {
		base := now
		if dateValid {
			base = date
		}
		return expires.Sub(base), true
	}
	return 5 * time.Minute, true
}

// cacheResponseAge 将响应年龄与经过的时间以及表面源年龄结合起来
func cacheResponseAge(header http.Header, now time.Time, elapsed time.Duration, date time.Time, dateValid bool) (time.Duration, bool) {
	age := time.Duration(0)
	if value := header.Get("Age"); value != "" {
		seconds, err := strconv.ParseUint(value, 10, 31)
		if err != nil {
			return 0, false
		}
		age = time.Duration(seconds) * time.Second
	}

	age += elapsed
	if dateValid && now.Sub(date) > age {
		age = now.Sub(date)
	}
	return age, true
}
