package geolocation

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

const fixture = "testdata/GeoIP2-City-Test.mmdb"

// TestLocalDatabaseIPv4IPv6AndMappedAddresses 验证本地数据库中的 IPv4、IPv6 及映射地址
func TestLocalDatabaseIPv4IPv6AndMappedAddresses(t *testing.T) {
	var r Resolver
	if err := r.Load(fixture); err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	// 解析原生和映射的 IPv4 以及原生 IPv6 地址
	gb := r.Lookup("81.2.69.142")
	if gb == nil || gb.CountryCode != "GB" || !strings.Contains(gb.Names["en"], "London") || !strings.Contains(gb.Names["zh-CN"], "英国") {
		t.Fatalf("unexpected IPv4 region: %#v", gb)
	}
	if !reflect.DeepEqual(gb, r.Lookup("::ffff:81.2.69.142")) {
		t.Fatal("IPv4 mapped lookup differs")
	}
	jp := r.Lookup("2001:218::")
	if jp == nil || jp.CountryCode != "JP" || !strings.Contains(jp.Names["en"], "Japan") || !strings.Contains(jp.Names["zh-CN"], "日本") {
		t.Fatalf("unexpected IPv6 region: %#v", jp)
	}

	// 保持结果与调用者无关，对于缺失的条目则保持未知状态
	gb.Names["en"] = "caller mutation"
	if strings.Contains(r.Lookup("81.2.69.142").Names["en"], "mutation") {
		t.Fatal("caller mutated database")
	}
	if r.Lookup("8.8.8.8") != nil {
		t.Fatal("missing fixture entry assigned a region")
	}
}

// TestCountryDatabaseAndWrongSchema 验证国家数据库和错误的数据库模式
func TestCountryDatabaseAndWrongSchema(t *testing.T) {
	var r Resolver
	if err := r.Load("testdata/GeoIP2-Country-Test.mmdb"); err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	loc := r.Lookup("81.2.69.142")
	if loc == nil || loc.CountryCode != "GB" || loc.Names["en"] != "United Kingdom" {
		t.Fatalf("country database result: %#v", loc)
	}
	if err := r.Load("testdata/GeoLite2-ASN-Test.mmdb"); err == nil {
		t.Fatal("ASN database accepted as a region database")
	}
	if r.Lookup("81.2.69.142") == nil {
		t.Fatal("wrong schema replaced running country database")
	}
}

// TestLocalDatabaseDisabledInvalidAndImmutableSnapshot 验证本地数据库已禁用，且快照无效且不可更改
func TestLocalDatabaseDisabledInvalidAndImmutableSnapshot(t *testing.T) {
	var r Resolver
	if r.Lookup("81.2.69.142") != nil {
		t.Fatal("disabled database returned a region")
	}
	data, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "city.mmdb")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := r.Load(path); err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	// 重写该文件，并确认加载的快照未发生变化
	if err := os.WriteFile(path, []byte("invalid replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	if r.Lookup("81.2.69.142") == nil {
		t.Fatal("file rewrite changed running snapshot")
	}

	// 在保留之前的数据库的同时，拒绝无效的替换内容
	for _, bad := range []string{path, fmt.Sprint(path, "-missing"), filepath.Dir(path)} {
		if err := r.Load(bad); err == nil {
			t.Fatal("invalid database loaded")
		}
		if r.Lookup("81.2.69.142") == nil {
			t.Fatal("failed replacement discarded previous database")
		}
	}
	if err := r.Load(""); err != nil || r.Lookup("81.2.69.142") != nil {
		t.Fatal("database disable failed", err)
	}

	// 拒绝超过大小限制的文件
	large := filepath.Join(t.TempDir(), "oversized.mmdb")
	file, err := os.Create(large)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(maxDatabaseSize + 1); err != nil {
		file.Close()
		t.Fatal(err)
	}
	file.Close()
	if err := r.Load(large); err == nil {
		t.Fatal("oversized database accepted")
	}
}

// TestNonPublicMalformedAndScopedAddressesAreUnknown 验证非公共、格式错误且范围受限的地址是否未知
func TestNonPublicMalformedAndScopedAddressesAreUnknown(t *testing.T) {
	for _, ip := range []string{
		"", "not-an-IP", "81.2.69.142:443", "81.2.69.142, 127.0.0.1", "81.2.69.142%zone",
		"0.0.0.0", "0.1.2.3", "127.0.0.1", "10.1.2.3", "172.16.1.1", "192.168.1.1", "169.254.1.1",
		"100.64.0.1", "192.0.0.1", "192.0.2.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1", "240.0.0.1", "255.255.255.255",
		"192.88.99.1", "::81.2.69.142", "64:ff9b::5102:458e", "100::1", "100:0:0:1::1", "2001::1", "2002::1", "3fff::1", "4000::1", "5f00::1",
		"::", "::1", "fc00::1", "fe80::1", "fe80::1%en0", "ff02::1", "2001:db8::1", "2001:2::1", "::ffff:127.0.0.1", "::ffff:192.0.2.1",
		"192.31.196.1", "192.52.193.1", "192.175.48.1", "2620:4f:8000::1", "64:ff9b:1::5102:458e", "fec0::1",
	} {
		if _, ok := publicIP(ip); ok {
			t.Fatalf("non-public or malformed address accepted: %s", ip)
		}
	}
}

// TestPublicAddressesAreLookedUpInTheirNativeForm 验证普通地址是否通过，并且已映射的地址是否被解映射
func TestPublicAddressesAreLookedUpInTheirNativeForm(t *testing.T) {
	for raw, expected := range map[string]string{
		"81.2.69.142": "81.2.69.142", "::ffff:81.2.69.142": "81.2.69.142", "2001:218::": "2001:218::",
		"2606:4700:4700::1111": "2606:4700:4700::1111", "192.0.1.1": "192.0.1.1", "2001:200::1": "2001:200::1",
	} {
		ip, ok := publicIP(raw)
		if !ok || ip.String() != expected {
			t.Fatalf("public address %s resolved to %s (%t)", raw, ip, ok)
		}
	}
}

// TestRegionLabelsFallbackDeduplicationAndUnsafeNames 验证区域标签的回退去重以及不安全的名称
func TestRegionLabelsFallbackDeduplicationAndUnsafeNames(t *testing.T) {
	regions := []names{{English: "Country", Chinese: "国家"}, {English: "Region"}, {English: "Region"}, {English: "City", Chinese: "城市"}}
	if got := label(regions, true, "CC"); got != "国家 · Region · 城市" {
		t.Fatal(got)
	}
	if got := label(regions, false, "CC"); got != "Country · Region · City" {
		t.Fatal(got)
	}
	if got := label([]names{{}, {English: "\nBad\tName"}, {English: strings.Repeat("x", 129)}, {English: "spoof\u202e"}}, false, "CC"); got != "CC" {
		t.Fatal("unsafe name or missing-country fallback", got)
	}
}

// TestConcurrentLookupReplacementAndClose 验证并发查找替换和关闭操作
func TestConcurrentLookupReplacementAndClose(t *testing.T) {
	var r Resolver
	if err := r.Load(fixture); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup

	// 在数据库替换过程中可以并发读取
	for range 6 {
		wg.Go(func() {
			for range 100 {
				loc := r.Lookup("81.2.69.142")
				if loc != nil && loc.CountryCode != "GB" {
					t.Error("corrupt concurrent result")
				}
			}
		})
	}

	for range 10 {
		if err := r.Close(); err != nil {
			t.Fatal(err)
		}
		if err := r.Load(fixture); err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
}
