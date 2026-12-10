// Package geolocation 从可选的本地 MMDB 查询仅供展示的地区信息
// 查询不访问网络，也不参与身份验证
package geolocation

import (
	"io"
	"net/netip"
	"os"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security/netpolicy"
	"github.com/oschwald/maxminddb-golang/v2"
)

// maxDatabaseSize 限制内存中持有的本地数据库文件
const maxDatabaseSize = 256 << 20

// Location 包含会话地址的公共区域标签
type Location struct {
	// CountryCode 持有两个字母的 ISO 国家代码
	CountryCode string `json:"country_code"`
	// Names 将每种界面语言映射到地区标签
	Names map[string]string `json:"names"`
}

// Resolver 拥有当前本地地理定位数据库快照
type Resolver struct {
	mu sync.RWMutex
	db *maxminddb.Reader
}

// Default 持有共享会话区域解析器
var Default Resolver

// Load 加载并验证本地地理位置数据库快照
func (r *Resolver) Load(path string) error {
	var next *maxminddb.Reader
	if path != "" {
		var err error
		if next, err = openDatabase(path); err != nil {
			return err
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	previous := r.db
	r.db = next
	if previous != nil {
		return previous.Close()
	}
	return nil
}

// openDatabase 读取一个有限大小的规则文件，并验证其结构和区域模式
func openDatabase(path string) (*maxminddb.Reader, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, apperrors.WithCause(apperrors.ErrGeolocationOpen, err)
	}
	defer file.Close()
	stat, err := file.Stat()
	if err != nil || !stat.Mode().IsRegular() || stat.Size() < 1 || stat.Size() > maxDatabaseSize {
		return nil, apperrors.ErrGeolocationFile
	}
	data, err := io.ReadAll(io.LimitReader(file, maxDatabaseSize+1))
	if err != nil || len(data) > maxDatabaseSize {
		return nil, apperrors.ErrGeolocationRead
	}

	// 仅接受经过验证的城市和国家数据库
	reader, err := maxminddb.OpenBytes(data)
	if err != nil {
		return nil, apperrors.WithCause(apperrors.ErrGeolocationInvalid, err)
	}
	switch reader.Metadata.DatabaseType {
	case "GeoIP2-City", "GeoLite2-City", "GeoIP2-Country", "GeoLite2-Country":
	default:
		reader.Close()
		return nil, apperrors.ErrGeolocationSchema
	}

	// 确认数据库类型受支持后再校验文件内容，通过后才交给请求查询
	if err := reader.Verify(); err != nil {
		reader.Close()
		return nil, apperrors.WithCause(apperrors.ErrGeolocationVerification, err)
	}
	return reader, nil
}

// Close 关闭当前加载的地理位置数据库
func (r *Resolver) Close() error { return r.Load("") }

// publicIP 解析存储的地址，并报告该地址是否允许公开区域查询
func publicIP(raw string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(raw)
	if err != nil || !netpolicy.PublicAddress(ip) {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

// names 持有某个地区的英文和中文标签
type names struct {
	English string `maxminddb:"en"`
	Chinese string `maxminddb:"zh-CN"`
}

// region 持有某个分区或城市的标签
type region struct {
	Names names `maxminddb:"names"`
}

// record 从数据库条目中解码国家、分区和城市字段
type record struct {
	Country struct {
		Code  string `maxminddb:"iso_code"`
		Names names  `maxminddb:"names"`
	} `maxminddb:"country"`
	Subdivisions []region `maxminddb:"subdivisions,maxsize:8"`
	City         region   `maxminddb:"city"`
}

// clean 移除控制字符并限定位置标签
func clean(value string) string {
	value = strings.TrimSpace(value)
	if !utf8.ValidString(value) || utf8.RuneCountInString(value) > 128 || strings.ContainsFunc(value, func(r rune) bool {
		return unicode.IsControl(r) || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069
	}) {
		return ""
	}
	return value
}

// label 选择本地化的位置标签
func label(regions []names, chinese bool, countryCode string) string {
	var parts []string
	seen := make(map[string]bool)
	for i, n := range regions {
		part := clean(n.English)
		if chinese {
			if translated := clean(n.Chinese); translated != "" {
				part = translated
			}
		}
		if part == "" && i == 0 {
			part = countryCode
		}
		if part != "" && !seen[part] {
			parts = append(parts, part)
			seen[part] = true
		}
	}
	return strings.Join(parts, " · ")
}

// Lookup 查找存储的会话地址对应的公共区域标签
func (r *Resolver) Lookup(raw string) *Location {
	ip, ok := publicIP(raw)
	if !ok {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.db == nil {
		return nil
	}

	// 解码该条目，并需要一个格式正确的国家代码
	var data record
	result := r.db.Lookup(ip)
	if !result.Found() || result.Decode(&data) != nil {
		return nil
	}
	code := data.Country.Code
	if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
		return nil
	}

	// 将标签从国家排列到城市
	regions := []names{data.Country.Names}
	for _, subdivision := range data.Subdivisions {
		regions = append(regions, subdivision.Names)
	}
	regions = append(regions, data.City.Names)
	return &Location{CountryCode: code, Names: map[string]string{"en": label(regions, false, code), "zh-CN": label(regions, true, code)}}
}
