package cimd

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// TestPublicAddresses 验证公共地址
func TestPublicAddresses(t *testing.T) {
	for _, raw := range []string{"8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111", "2001:4860:4860::8888"} {
		if !PublicAddress(netip.MustParseAddr(raw)) {
			t.Errorf("public address rejected: %s", raw)
		}
	}
	for _, raw := range []string{
		"0.0.0.0", "0.1.2.3", "10.1.2.3", "100.64.0.1", "100.127.255.254", "127.0.0.1", "127.9.8.7", "169.254.169.254", "172.16.0.1", "192.168.1.1",
		"192.0.0.9", "192.0.2.1", "192.31.196.1", "192.52.193.1", "192.88.99.1", "192.175.48.1", "198.18.0.1", "198.51.100.1", "203.0.113.1",
		"224.0.0.1", "240.0.0.1", "255.255.255.255",
		"::", "::1", "::ffff:127.0.0.1", "::ffff:8.8.8.8", "64:ff9b::7f00:1", "64:ff9b:1::1", "100::1", "100:0:0:1::1",
		"2001::1", "2001:1::1", "2001:2::1", "2001:20::1", "2001:db8::1", "2002:7f00:1::1", "2620:4f:8000::1", "3fff::1", "4000::1", "5f00::1",
		"fc00::1", "fe80::1", "ff00::1", "fe80::1%eth0",
	} {
		if PublicAddress(netip.MustParseAddr(raw)) {
			t.Errorf("special-use address accepted: %s", raw)
		}
	}
	if PublicAddress(netip.Addr{}) {
		t.Fatal("invalid address accepted")
	}
}

// TestDNSPinning 验证 DNS 固定功能
func TestDNSPinning(t *testing.T) {
	for _, test := range []struct {
		name      string
		addresses []net.IPAddr
		allowed   bool
	}{
		{"public", []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}, {IP: net.ParseIP("1.1.1.1")}}, true},
		{"mixed", []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}, {IP: net.ParseIP("127.0.0.1")}}, false},
		{"metadata", []net.IPAddr{{IP: net.ParseIP("169.254.169.254")}}, false},
		{"v6_zone", []net.IPAddr{{IP: net.ParseIP("2606:4700::1111"), Zone: "eth0"}}, false},
		{"empty", nil, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := NewFetcher()

			// 统计地址查找和拨号次数，以验证被拒绝的主机从未到达传输层
			lookups, dials := 0, 0
			f.lookup = func(_ context.Context, host string) ([]net.IPAddr, error) {
				lookups++
				if host != "client.example" || lookups > 1 {
					t.Fatal("hostname resolved again", host)
				}
				return test.addresses, nil
			}
			f.dial = func(_ context.Context, network, address string) (net.Conn, error) {
				dials++

				if network != "tcp" || address != "8.8.8.8:443" {
					t.Fatalf("dial escaped pinned address: %s %s", network, address)
				}
				a, b := net.Pipe()
				b.Close()
				return a, nil
			}
			conn, err := f.dialPublic(context.Background(), "tcp", "client.example:443")
			if conn != nil {
				conn.Close()
			}
			if test.allowed && (err != nil || dials != 1) || !test.allowed && (err == nil || dials != 0) || lookups != 1 {
				t.Fatalf("lookups=%d dials=%d err=%v", lookups, dials, err)
			}
		})
	}
}

// tlsFixture 指导传输层的最终实际 IP 地址向本地 TLS 监听器进行拨号
func tlsFixture(t *testing.T, handler http.HandlerFunc) (*Fetcher, string, *atomic.Int64) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	f := NewFetcher()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	f.client.Transport.(*http.Transport).TLSClientConfig.RootCAs = pool
	var resolutions atomic.Int64
	f.lookup = func(_ context.Context, host string) ([]net.IPAddr, error) {
		resolutions.Add(1)

		if host != "example.com" {
			t.Errorf("unexpected hostname: %s", host)
		}
		return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
	}
	f.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "93.184.216.34:443" {
			t.Errorf("unpinned destination: %s", address)
		}
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	return f, "https://example.com/oauth/client-metadata", &resolutions
}

// TestFetchTLS 验证获取 TLS 证书的操作
func TestFetchTLS(t *testing.T) {
	var calls atomic.Int64
	f, id, resolutions := tlsFixture(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "GET" || r.Host != "example.com" || r.URL.Path != "/oauth/client-metadata" {
			t.Errorf("incorrect metadata request: %s %s %s", r.Method, r.Host, r.URL.Path)
		}
		for name := range r.Header {
			if !slices.Contains([]string{"Accept", "Accept-Encoding", "User-Agent", "Connection"}, name) {
				t.Errorf("unexpected request header: %s", name)
			}
		}

		if r.Header.Get("Accept") != "application/json" || r.Header.Get("Accept-Encoding") != "identity" || r.Header.Get("User-Agent") != "Cerunite-CIMD/1" {
			t.Error("metadata request negotiation changed")
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "max-age=600")
		w.Header().Set("Set-Cookie", "tracking=ignored; Secure")
		w.Write([]byte(
			`{"client_id":"https://example.com/oauth/client-metadata","redirect_uris":["http://127.0.0.1/cb"],"client_uri":"https://unrelated.example/about"}`))
	})
	// 环境代理配置不得拦截请求
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("ALL_PROXY", "http://127.0.0.1:1")

	for range 2 {
		doc, err := f.Fetch(context.Background(), id)
		if err != nil || doc.Metadata.ClientID != id || time.Until(doc.ExpiresAt) < 595*time.Second || time.Until(doc.ExpiresAt) > 601*time.Second {
			t.Fatalf("TLS fetch: %+v %v", doc, err)
		}
	}
	if calls.Load() != 2 || resolutions.Load() != 2 {
		t.Fatalf("unexpected redirect, external-reference fetch or connection reuse: calls=%d DNS=%d", calls.Load(), resolutions.Load())
	}
}

// TestFetchRejections 验证获取失败的情况
func TestFetchRejections(t *testing.T) {
	tests := []struct {
		name        string
		status      int
		contentType string
		encoding    string
		body        string
		want        error
	}{
		{"redirect", 302, "application/json", "", `{}`, apperrors.ErrClientMetadataInvalid},
		{"not_modified", 304, "application/json", "", "", apperrors.ErrClientMetadataInvalid},
		{"not_found", 404, "application/json", "", `{}`, apperrors.ErrClientMetadataInvalid},
		{"busy", 429, "application/json", "", `{}`, apperrors.ErrClientMetadataUnavailable},
		{"unavailable", 503, "application/json", "", `{}`, apperrors.ErrClientMetadataUnavailable},
		{"wrong_type", 200, "text/html", "", `{}`, apperrors.ErrClientMetadataInvalid},
		{"missing_type", 200, "", "", `{}`, apperrors.ErrClientMetadataInvalid},
		{"compressed", 200, "application/json", "gzip", `{}`, apperrors.ErrClientMetadataInvalid},
		{"oversized", 200, "application/json", "", strings.Repeat("x", MaxDocumentBytes+1), apperrors.ErrClientMetadataInvalid},
		{"malformed", 200, "application/json", "", `{"a":`, apperrors.ErrClientMetadataInvalid},
		{"mismatch", 200, "application/json", "", `{"client_id":"https://other.example/metadata"}`, apperrors.ErrClientMetadataIdentity},
	}

	// 通过本地 TLS 传输层执行每个元数据拒绝操作
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int64
			f, id, _ := tlsFixture(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Content-Type", test.contentType)
				w.Header().Set("Content-Encoding", test.encoding)
				w.Header().Set("Location", "https://example.com/internal")
				w.Header().Set("Cache-Control", "max-age=86400")
				w.WriteHeader(test.status)
				w.Write([]byte(test.body))
			})

			for range 2 {
				doc, err := f.Fetch(context.Background(), id)
				if !errors.Is(err, test.want) || doc.Metadata.ClientID != "" || !doc.ExpiresAt.IsZero() {
					t.Fatalf("error/result: %+v %v; expected %v", doc, err, test.want)
				}
			}
			if calls.Load() != 2 {
				t.Fatal("followed redirect or cached an error", calls.Load())
			}
		})
	}
	t.Run("special_use", func(t *testing.T) {
		f := NewFetcher()

		f.lookup = func(context.Context, string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
		}
		f.dial = func(context.Context, string, string) (net.Conn, error) {
			t.Fatal("special-use address dialled")
			return nil, nil
		}
		if _, err := f.Fetch(context.Background(), testID); !errors.Is(err, apperrors.ErrClientMetadataAddress) {
			t.Fatal("address rejection lost its classification", err)
		}
	})
	t.Run("untrusted_certificate", func(t *testing.T) {
		f, id, _ := tlsFixture(t, func(http.ResponseWriter, *http.Request) { t.Error("TLS request reached handler") })
		f.client.Transport.(*http.Transport).TLSClientConfig.RootCAs = x509.NewCertPool()

		if _, err := f.Fetch(context.Background(), id); !errors.Is(err, apperrors.ErrClientMetadataInvalid) {
			t.Fatal("TLS trust failure should be terminal", err)
		}
	})
	t.Run("cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := NewFetcher().Fetch(ctx, testID); !errors.Is(err, apperrors.ErrClientMetadataUnavailable) {
			t.Fatal("cancelled request", err)
		}
	})
}

// TestConcurrencyBound 验证并发限制
func TestConcurrencyBound(t *testing.T) {
	// 在检查下一个请求之前，先阻止足够的 DNS 查询以填充并发窗口
	f := NewFetcher()
	var started sync.WaitGroup
	started.Add(cap(f.limit))
	release := make(chan struct{})
	f.lookup = func(ctx context.Context, _ string) ([]net.IPAddr, error) {
		started.Done()
		select {
		case <-release:
		case <-ctx.Done():
		}
		return nil, errors.New("test unavailable")
	}
	var finished sync.WaitGroup
	finished.Add(cap(f.limit))

	for i := 0; i < cap(f.limit); i++ {
		go func() { defer finished.Done(); f.Fetch(context.Background(), testID) }()
	}
	started.Wait()
	before := time.Now()
	_, err := f.Fetch(context.Background(), testID)
	close(release)
	finished.Wait()
	if !errors.Is(err, apperrors.ErrClientMetadataUnavailable) || time.Since(before) > time.Second {
		t.Fatal("concurrency limit did not reject promptly", err)
	}
	if len(f.limit) != 0 {
		t.Fatal("failed requests leaked concurrency slots")
	}
}

// TestCacheLifetime 验证缓存的生命周期
func TestCacheLifetime(t *testing.T) {
	now := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)

	// 在固定时间比较缓存指令，以隔离新鲜度计算
	for _, test := range []struct {
		name string
		head http.Header
		want time.Duration
	}{
		{"default", http.Header{}, 300 * time.Second},
		{"max_age", http.Header{"Cache-Control": {"max-age=600"}}, 600 * time.Second},
		{"quoted", http.Header{"Cache-Control": {`max-age="600"`}}, 600 * time.Second},
		{"maximum", http.Header{"Cache-Control": {"max-age=2147483647"}}, 24 * time.Hour},
		{"shared_precedence", http.Header{"Cache-Control": {"max-age=600, s-maxage=120"}}, 120 * time.Second},
		{"no_store", http.Header{"Cache-Control": {"max-age=600, no-store"}}, 0},
		{"no_cache", http.Header{"Cache-Control": {`max-age=600, no-cache="Set-Cookie"`}}, 0},

		{"private", http.Header{"Cache-Control": {"max-age=600, private"}}, 0},
		{"zero", http.Header{"Cache-Control": {"max-age=0"}}, 0},
		{"duplicate", http.Header{"Cache-Control": {"max-age=600", "max-age=600"}}, 0},
		{"invalid", http.Header{"Cache-Control": {"max-age=-1"}}, 0},
		{"age", http.Header{"Cache-Control": {"max-age=600"}, "Age": {"100"}}, 500 * time.Second},
		{"bad_age", http.Header{"Age": {"-1"}}, 0},
		{"expired_age", http.Header{"Cache-Control": {"max-age=60"}, "Age": {"100"}}, 0},
		{"apparent_age", http.Header{"Cache-Control": {"max-age=600"}, "Date": {now.Add(-200 * time.Second).Format(http.TimeFormat)}, "Age": {"100"}},
			400 * time.Second},
		{"expires", http.Header{"Expires": {now.Add(600 * time.Second).Format(http.TimeFormat)}}, 600 * time.Second},
		{"precedence", http.Header{"Cache-Control": {"max-age=60"}, "Expires": {now.Add(600 * time.Second).Format(http.TimeFormat)}}, 60 * time.Second},
		{"vary_cookie", http.Header{"Vary": {"Cookie"}}, 0},
		{"vary_star", http.Header{"Vary": {"*"}}, 0},

		{"vary_accept", http.Header{"Vary": {"Accept"}}, 300 * time.Second},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := cacheLifetime(test.head, now, 0); got != test.want {
				t.Fatalf("cache lifetime=%s; expected %s", got, test.want)
			}
		})
	}
	if got := cacheLifetime(http.Header{"Cache-Control": {"max-age=60"}, "Age": {"10"}}, now, 2*time.Second); got != 48*time.Second {
		t.Fatal("response time missing from corrected age", got)
	}
}
