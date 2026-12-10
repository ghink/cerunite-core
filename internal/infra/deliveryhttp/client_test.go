package deliveryhttp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security/netpolicy"
	"go.gh.ink/toolbox/data"
)

// proxyRequests 统计在进程环境中到达的代理服务器的请求数量
var proxyRequests atomic.Int64

// TestMain 在传输层读取之前，将代理环境指向本地监听器
func TestMain(m *testing.M) {
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxyRequests.Add(1)
		w.WriteHeader(http.StatusTeapot)
	}))
	for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		os.Setenv(key, proxy.URL)
	}
	os.Unsetenv("NO_PROXY")
	os.Unsetenv("no_proxy")

	code := m.Run()
	proxy.Close()
	os.Exit(code)
}

// loadPolicy 以给定的模式和出站例外情况安装配置
func loadPolicy(t *testing.T, development bool, allowed ...string) {
	t.Helper()
	data := fmt.Sprintf(`development: %t
urls:
  api: https://localhost:8080
  account: https://localhost:3000
security:
  encryption_key: MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE=
  signing_key_file: unused.pem
  rp_id: localhost
delivery:
  allowed_cidrs: [%s]
`, development, strings.Join(allowed, ", "))
	path := filepath.Join(t.TempDir(), "config.yaml")

	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	if err := config.Load(path, nil); err != nil {
		t.Fatal(err)
	}
}

// resolveTo 用固定的答案替换主机解析，对字面量进行处理并统计查找次数
func resolveTo(t *testing.T, answers map[string][]string) *atomic.Int64 {
	t.Helper()
	previous := resolveHost
	t.Cleanup(func() { resolveHost = previous })
	lookups := new(atomic.Int64)

	resolveHost = func(_ context.Context, host string) ([]net.IPAddr, error) {
		lookups.Add(1)
		if literal, err := netip.ParseAddr(host); err == nil {
			return []net.IPAddr{{IP: literal.AsSlice(), Zone: literal.Zone()}}, nil
		}
		literals, known := answers[host]
		if !known {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		addresses := make([]net.IPAddr, 0, len(literals))
		for _, literal := range literals {
			addresses = append(addresses, net.IPAddr{IP: net.ParseIP(literal)})
		}
		return addresses, nil
	}
	return lookups
}

// loopbackServer 启动本地 HTTP 服务器并返回其端口信息
func loopbackServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, string) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return server, port
}

// specialAddresses 列出在生产环境中，投递策略必须拒绝的地址
func specialAddresses() []string {
	return []string{
		// IPv4 专用范围
		"0.0.0.0", "0.1.2.3", "10.0.0.1", "10.255.255.255", "100.64.0.1", "100.127.255.254", "127.0.0.1", "127.255.255.254",
		"169.254.169.254", "172.16.0.1", "172.31.255.254", "192.0.0.1", "192.0.0.170", "192.0.2.1", "192.31.196.1",
		"192.52.193.1", "192.88.99.1", "192.168.1.10", "192.175.48.1", "198.18.0.1", "198.19.255.254", "198.51.100.1",
		"203.0.113.1", "224.0.0.1", "239.255.255.250", "240.0.0.1", "255.255.255.255",

		// 全球单播之外的 IPv6 空间
		"::", "::1", "::10.0.0.1", "::8.8.8.8", "100::1", "fc00::1", "fd12:3456:789a::1", "fe80::1", "fec0::1", "ff02::1",
		"ff0e::1", "4000::1", "5f00::1", "8000::1",

		// 特殊用途的全局单播范围
		"2001::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "2001:2::1", "2001:10::1", "2001:20::1", "2001:1ff:ffff::1",
		"2001:db8::1", "2002::1", "2002:0a00:0001::1", "2620:4f:8000::1", "3fff::1", "3fff:fff:ffff::1",

		// 非公共 IPv4 地址的 IPv4 映射和 NAT64 形式
		"::ffff:10.0.0.1", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:192.0.2.1", "::ffff:0.0.0.0",
		"64:ff9b::a00:1", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:ff9b::c0a8:10a", "64:ff9b::6440:1", "64:ff9b::",
		"64:ff9b:1::a00:1", "64:ff9b:1::808:808", "64:ff9b:1:a00:1::", "64:ff9b:0:1::808:808",
	}
}

// publicAddresses 列出投递策略必须无条件接受的地址
func publicAddresses() []string {
	return []string{
		"1.1.1.1", "8.8.8.8", "81.2.69.142", "100.63.255.254", "100.128.0.1", "172.15.255.254", "172.32.0.1", "192.0.1.1",
		"192.0.3.1", "198.17.255.254", "198.20.0.1", "223.255.255.254", "2001:200::1", "2001:218::1", "2001:4860:4860::8888",
		"2606:4700:4700::1111", "2a00:1450:4001::1", "3ffe::1", "::ffff:8.8.8.8", "::ffff:1.1.1.1", "64:ff9b::808:808",
		"64:ff9b::5102:458e",
	}
}

// TestPermittedFollowsTheSpecialPurposeTable 验证每种特殊形式是否被拒绝，并允许公共空间的使用
func TestPermittedFollowsTheSpecialPurposeTable(t *testing.T) {
	loadPolicy(t, false)
	for _, literal := range specialAddresses() {
		if Permitted(net.ParseIP(literal)) {
			t.Errorf("special-purpose address %s was permitted", literal)
		}
	}
	for _, literal := range publicAddresses() {
		if !Permitted(net.ParseIP(literal)) {
			t.Errorf("public address %s was refused", literal)
		}
	}

	if Permitted(nil) || Permitted(net.IP{1, 2, 3}) || PermittedAddress(netip.Addr{}) {
		t.Error("malformed address was permitted")
	}
	if PermittedAddress(netip.MustParseAddr("2606:4700:4700::1111%eth0")) {
		t.Error("scoped address was permitted")
	}
}

// TestPublicAddressExcludesTranslationPrefixes 仅检查共享谓词，仅针对本地地址
func TestPublicAddressExcludesTranslationPrefixes(t *testing.T) {
	for _, literal := range specialAddresses() {
		if netpolicy.PublicAddress(netip.MustParseAddr(literal)) {
			t.Errorf("special-purpose address %s was treated as public", literal)
		}
	}
	for _, literal := range []string{"64:ff9b::808:808", "64:ff9b::5102:458e"} {
		if netpolicy.PublicAddress(netip.MustParseAddr(literal)) {
			t.Errorf("translated address %s was treated as native public space", literal)
		}
	}

	for _, literal := range []string{"8.8.8.8", "::ffff:8.8.8.8", "2606:4700:4700::1111", "2001:218::1"} {
		if !netpolicy.PublicAddress(netip.MustParseAddr(literal)) {
			t.Errorf("public address %s was refused", literal)
		}
	}
	if netpolicy.PublicAddress(netip.Addr{}) || netpolicy.PublicAddress(netip.MustParseAddr("2606:4700:4700::1111%eth0")) {
		t.Error("invalid or scoped address was treated as public")
	}
}

// TestPermittedAllowsLoopbackOnlyInDevelopment 双向验证开发异常
func TestPermittedAllowsLoopbackOnlyInDevelopment(t *testing.T) {
	loopback := []string{"127.0.0.1", "127.8.9.10", "::1", "::ffff:127.0.0.1"}

	loadPolicy(t, false)
	for _, literal := range loopback {
		if Permitted(net.ParseIP(literal)) {
			t.Errorf("production permitted loopback address %s", literal)
		}
	}

	loadPolicy(t, true)
	for _, literal := range loopback {
		if !Permitted(net.ParseIP(literal)) {
			t.Errorf("development refused loopback address %s", literal)
		}
	}
	for _, literal := range []string{"10.0.0.1", "169.254.169.254", "192.168.1.10", "fc00::1", "64:ff9b::7f00:1", "0.0.0.0"} {
		if Permitted(net.ParseIP(literal)) {
			t.Errorf("development permitted non-loopback special address %s", literal)
		}
	}
}

// TestPermittedHonoursConfiguredExceptions 验证部署者配置的例外规则准确匹配地址，并在重新加载后生效
func TestPermittedHonoursConfiguredExceptions(t *testing.T) {
	loadPolicy(t, false, "10.20.0.0/16", "fd00:20::/32", "192.168.7.9/32", "64:ff9b:1::/48", "'::ffff:172.16.5.0/120'")
	inside := []string{
		"10.20.0.1", "10.20.255.254", "::ffff:10.20.3.4", "fd00:20::1", "192.168.7.9", "64:ff9b:1::a00:1", "172.16.5.9",
		"::ffff:172.16.5.200",
	}
	for _, literal := range inside {
		if !Permitted(net.ParseIP(literal)) {
			t.Errorf("configured exception did not permit %s", literal)
		}
	}
	outside := []string{"10.21.0.1", "10.19.255.254", "fd00:21::1", "192.168.7.10", "64:ff9b:2::a00:1", "172.16.6.1", "127.0.0.1"}
	for _, literal := range outside {
		if Permitted(net.ParseIP(literal)) {
			t.Errorf("configured exception permitted unrelated address %s", literal)
		}
	}

	// 避免 IPv6 例外情况覆盖 IPv4 目标地址
	loadPolicy(t, false, "'::/0'", "'::ffff:0:0/90'")
	if Permitted(net.ParseIP("10.20.0.1")) || Permitted(net.ParseIP("::ffff:10.20.0.1")) || !Permitted(net.ParseIP("fd00:20::1")) {
		t.Error("an IPv6 exception was applied to IPv4 destinations or ignored for IPv6")
	}

	// 替换配置，并停止适用之前的例外情况
	loadPolicy(t, false, "10.21.0.0/16")
	if Permitted(net.ParseIP("10.20.0.1")) || !Permitted(net.ParseIP("10.21.0.1")) {
		t.Error("exceptions did not follow the reloaded configuration")
	}
	loadPolicy(t, false)
	if Permitted(net.ParseIP("10.21.0.1")) || !Permitted(net.ParseIP("8.8.8.8")) {
		t.Error("removed exceptions still applied")
	}

	// 更改已发布的列表，并要求解析新的字面量
	config.Get().Delivery.AllowedCIDRs = []string{"10.22.0.0/16"}
	if !Permitted(net.ParseIP("10.22.0.1")) || Permitted(net.ParseIP("10.21.0.1")) {
		t.Error("exceptions did not follow the current configuration value")
	}
}

// TestAllowedPrefixesAreParsedOncePerConfiguration 检查重复检查，重用解析后的异常
func TestAllowedPrefixesAreParsedOncePerConfiguration(t *testing.T) {
	loadPolicy(t, false, "10.20.0.0/16", "fd00:20::/32")
	Permitted(net.ParseIP("10.20.0.1"))
	first := allowedCache.Load()

	for range 100 {
		Permitted(net.ParseIP("10.20.0.1"))
		Permitted(net.ParseIP("8.8.8.8"))
	}
	if first == nil || allowedCache.Load() != first || len(first.prefixes) != 2 {
		t.Fatal("configured exceptions were parsed again without a configuration change")
	}

	loadPolicy(t, false, "10.20.0.0/16")
	Permitted(net.ParseIP("10.20.0.1"))
	if next := allowedCache.Load(); next == first || len(next.prefixes) != 1 {
		t.Fatal("changed exceptions were not parsed")
	}
}

// TestDialRefusesHostWithAnyUnverifiedAddress 验证一个私密答案后，在建立连接之前会拒绝主机
func TestDialRefusesHostWithAnyUnverifiedAddress(t *testing.T) {
	loadPolicy(t, false, "127.0.0.1/32")
	connections := new(atomic.Int64)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("local networking unavailable: %v", err)
	}
	defer listener.Close()

	// 统计所有到达允许监听器的连接数量
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			conn.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	resolveTo(t, map[string][]string{
		"mixed.example.test":    {"127.0.0.1", "10.0.0.1"},
		"reversed.example.test": {"169.254.169.254", "127.0.0.1"},
		"mapped.example.test":   {"127.0.0.1", "::ffff:192.168.1.10"},
		"nat64.example.test":    {"127.0.0.1", "64:ff9b::a00:1"},
	})

	for _, host := range []string{"mixed.example.test", "reversed.example.test", "mapped.example.test", "nat64.example.test"} {
		conn, err := DialContext(context.Background(), "tcp", net.JoinHostPort(host, port))
		if conn != nil {
			conn.Close()
		}
		if !errors.Is(err, apperrors.ErrDeliveryAddress) {
			t.Errorf("%s was not refused by the address policy: %v", host, err)
		}
	}
	if connections.Load() != 0 {
		t.Fatal("a connection was opened to a host with an unverified address")
	}

	// 拒绝相同的字面目标规则
	for _, address := range []string{"10.0.0.1:443", "[::1]:443", "[fe80::1%lo0]:443", "169.254.169.254:80"} {
		if _, err := DialContext(context.Background(), "tcp", address); !errors.Is(err, apperrors.ErrDeliveryAddress) {
			t.Errorf("literal destination %s was not refused: %v", address, err)
		}
	}
}

// TestDialConnectsToVerifiedAddressWithoutSecondResolution 验证拨号时直接连接已经核验的 IP 地址，避免再次解析域名
func TestDialConnectsToVerifiedAddressWithoutSecondResolution(t *testing.T) {
	loadPolicy(t, true)
	_, port := loopbackServer(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	lookups := resolveTo(t, map[string][]string{
		"hook.example.test":     {"127.0.0.1"},
		"fallback.example.test": {"::1", "127.0.0.1"},
		"empty.example.test":    {},
	})

	// 通过一个只有替换的解析器才知道的名称来联系听众
	for index, host := range []string{"hook.example.test", "fallback.example.test"} {
		conn, err := DialContext(context.Background(), "tcp", net.JoinHostPort(host, port))
		if err != nil {
			t.Fatalf("verified destination %s was not reached: %v", host, err)
		}
		remote := conn.RemoteAddr().String()
		conn.Close()
		if remote != net.JoinHostPort("127.0.0.1", port) || lookups.Load() != int64(index+1) {
			t.Fatalf("%s connected to %s after %d lookups", host, remote, lookups.Load())
		}
	}

	// 将解决失败与策略拒绝区分开来
	_, err := DialContext(context.Background(), "tcp", net.JoinHostPort("missing.example.test", port))
	var dns *net.DNSError
	if !errors.Is(err, apperrors.ErrDeliveryResolution) || !errors.As(err, &dns) || errors.Is(err, apperrors.ErrDeliveryAddress) {
		t.Fatalf("resolution failure lost its classification or cause: %v", err)
	}
	if _, err = DialContext(context.Background(), "tcp", net.JoinHostPort("empty.example.test", port)); !errors.Is(err, apperrors.ErrDeliveryResolution) {
		t.Fatalf("empty resolution was not reported: %v", err)
	}
	if _, err = DialContext(context.Background(), "tcp", "hook.example.test"); err == nil || apperrors.Known(err) {
		t.Fatalf("malformed destination was not reported as a transport error: %v", err)
	}
}

// TestClientDoesNotFollowRedirects 验证重定向响应返回时未联系目标对象
func TestClientDoesNotFollowRedirects(t *testing.T) {
	loadPolicy(t, true)
	followed := new(atomic.Int64)
	target, _ := loopbackServer(t, func(http.ResponseWriter, *http.Request) { followed.Add(1) })
	_, port := loopbackServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, data.StrConcat(target.URL, "/internal"), http.StatusFound)
	})
	resolveTo(t, map[string][]string{"hook.example.test": {"127.0.0.1"}})

	for _, method := range []string{http.MethodGet, http.MethodPost} {
		request, err := http.NewRequest(method, data.StrConcat("http://", net.JoinHostPort("hook.example.test", port), "/events"), strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		response, err := Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusFound || response.Header.Get("Location") != data.StrConcat(target.URL, "/internal") {
			t.Fatalf("redirect response was not returned to the caller: %d", response.StatusCode)
		}
	}
	if followed.Load() != 0 {
		t.Fatal("redirect target was contacted")
	}
}

// TestClientIgnoresEnvironmentProxy 尽管存在代理变量，验证后的请求仍会被发送到指定的地址
func TestClientIgnoresEnvironmentProxy(t *testing.T) {
	loadPolicy(t, true)
	direct := new(atomic.Int64)
	_, port := loopbackServer(t, func(w http.ResponseWriter, _ *http.Request) {
		direct.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	resolveTo(t, map[string][]string{"hook.example.test": {"127.0.0.1"}})
	if os.Getenv("HTTP_PROXY") == "" || os.Getenv("HTTPS_PROXY") == "" {
		t.Fatal("proxy environment was not prepared")
	}

	response, err := Client().Get(data.StrConcat("http://", net.JoinHostPort("hook.example.test", port), "/events"))
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent || direct.Load() != 1 || proxyRequests.Load() != 0 {
		t.Fatalf("request was not sent directly: status %d, direct %d, proxied %d", response.StatusCode, direct.Load(), proxyRequests.Load())
	}

	transport, ok := Client().Transport.(*http.Transport)
	if !ok || transport.Proxy != nil || !transport.DisableKeepAlives || transport.DialContext == nil {
		t.Fatal("client transport permits a proxy, connection reuse or an unverified dialler")
	}
}

// TestClientRefusesUnverifiedDestinationsInProduction 验证客户端是否将策略应用于回环地址和私有主机
func TestClientRefusesUnverifiedDestinationsInProduction(t *testing.T) {
	loadPolicy(t, false)
	reached := new(atomic.Int64)
	server, port := loopbackServer(t, func(http.ResponseWriter, *http.Request) { reached.Add(1) })
	resolveTo(t, map[string][]string{"hook.example.test": {"127.0.0.1"}})

	for _, address := range []string{server.URL, data.StrConcat("http://", net.JoinHostPort("hook.example.test", port))} {
		response, err := Client().Get(address)
		if response != nil {
			response.Body.Close()
		}
		if !errors.Is(err, apperrors.ErrDeliveryAddress) {
			t.Fatalf("production request to loopback was not refused: %v", err)
		}
	}
	if reached.Load() != 0 {
		t.Fatal("production request reached a loopback server")
	}

	// 允许相同的目标通过明确的例外情况
	loadPolicy(t, false, "127.0.0.0/8")
	response, err := Client().Get(data.StrConcat("http://", net.JoinHostPort("hook.example.test", port)))
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if reached.Load() != 1 {
		t.Fatal("configured exception did not reach the server")
	}
}
