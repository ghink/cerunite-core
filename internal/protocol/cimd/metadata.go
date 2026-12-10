// Package cimd 验证不可信的 OAuth 客户端 ID 元数据文档
package cimd

// cspell:ignore jsontext jsonv

import (
	"crypto/sha256"
	"encoding/json/jsontext"
	options "encoding/json/v2"
	"errors"
	"net"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/protocol/oidcscope"
	"git.ghink.net/ghink/cerunite-core/internal/protocol/redirect"
	"go.gh.ink/json"
	jsonv2 "go.gh.ink/json/v2"
	"go.gh.ink/toolbox/data"
)

const (
	// MaxDocumentBytes 限制接受的客户端元数据响应大小
	MaxDocumentBytes = 5 * 1024
	// MaxURLBytes 限制客户端元数据标识符和重定向地址
	MaxURLBytes  = 2048
	maxRedirects = 20
)

// 从根对象向内计算嵌套深度，每个子值在解码前都要经过这项检查
var metadataDepthLimit = options.WithUnmarshalers(options.UnmarshalFromFunc(func(decoder *jsontext.Decoder, _ *any) error {
	if decoder.StackDepth() > 16 {
		return apperrors.ErrClientMetadataInvalid
	}

	// ErrUnsupported 通知 json/v2 接手当前值，继续按默认规则解码
	return errors.ErrUnsupported
}))

// Metadata 包含已验证的公共客户端个人资料
type Metadata struct {
	// ClientID 标识精确的 HTTPS 元数据文档
	ClientID string `json:"client_id"`
	// Name 提供应用程序显示名称
	Name string `json:"client_name"`
	// Redirects 列出允许的授权回调
	Redirects []string `json:"redirect_uris"`
	// Scopes 列出支持的身份和刷新权限
	Scopes []string `json:"scopes"`
	// Refresh 启用刷新令牌授权
	Refresh bool `json:"refresh"`
	// ClientURI 链接到应用主页
	ClientURI string `json:"client_uri,omitempty"`
	// PolicyURI 链接到隐私政策
	PolicyURI string `json:"policy_uri,omitempty"`
	// TermsURI 服务条款链接
	TermsURI string `json:"tos_uri,omitempty"`
	// LogoURI 标识应用标志
	LogoURI string `json:"logo_uri,omitempty"`
}

// Fingerprint 对有效的客户端元数据字段进行哈希处理
func (m Metadata) Fingerprint() string {
	b, _ := json.Marshal(m)
	return data.HexString(sha256.Sum256(b))
}

// Identifier 验证精确的客户端元数据标识符
func Identifier(raw string) (*url.URL, error) {
	u, err := absoluteURL(raw)
	if err != nil || u.Scheme != "https" || u.Path == "" || u.Path == "/" {
		return nil, apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.identifier")
	}
	for segment := range strings.SplitSeq(u.Path, "/") {
		if segment == "." || segment == ".." {
			return nil, apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.identifier")
		}
	}
	// 拒绝编码后的路径分隔符
	lower := strings.ToLower(u.EscapedPath())
	if strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") {
		return nil, apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.identifier")
	}
	return u, nil
}

// absoluteURL 验证并解析一个绝对客户端元数据地址
func absoluteURL(raw string) (*url.URL, error) {
	if raw == "" || len(raw) > MaxURLBytes || strings.ContainsAny(raw, "\\#") {
		return nil, apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.absolute_url")
	}
	for _, r := range raw {
		if r < 0x21 || r > 0x7e {
			return nil, apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.absolute_url")
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.User != nil || u.Host == "" || u.Hostname() == "" || u.Fragment != "" || u.RawFragment != "" {
		return nil, apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.absolute_url")
	}

	// 在接受可选的数字端口之前，先验证主机身份
	host := u.Hostname()
	if strings.HasSuffix(host, ".") || strings.ContainsAny(host, "%*_") {
		return nil, apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.absolute_url")
	}
	if net.ParseIP(host) == nil {
		if len(host) > 253 {
			return nil, apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.absolute_url")
		}
		for label := range strings.SplitSeq(host, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return nil, apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.absolute_url")
			}
			for _, r := range label {
				if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
					return nil, apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.absolute_url")
				}
			}
		}
	}

	if strings.HasSuffix(u.Host, ":") {
		return nil, apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.absolute_url")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return nil, apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.absolute_url")
		}
	}
	return u, nil
}

// Redirect 验证一个 HTTPS 或显式回环客户端回调
func Redirect(raw string) error {
	u, err := absoluteURL(raw)
	if err != nil || strings.Contains(raw, "*") || !redirect.ValidResponseQuery(raw) {
		return apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.redirect")
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" && loopback(u.Hostname()) {
		return nil
	}
	return apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.redirect")
}

// loopback 验证地址是否指向回环主机
func loopback(host string) bool {
	// 匹配支持的字面循环回环主机
	return host == "127.0.0.1" || host == "::1" || host == "localhost"
}

// MatchesRedirect 将回调与已注册的元数据重定向规则进行匹配
func MatchesRedirect(registered []string, candidate string) bool {
	if Redirect(candidate) != nil {
		return false
	}
	for _, raw := range registered {
		if Redirect(raw) != nil {
			continue
		}
		if raw == candidate {
			return true
		}

		want, _ := url.Parse(raw)
		got, _ := url.Parse(candidate)
		if want.Scheme != "http" || got.Scheme != "http" || !loopback(want.Hostname()) || want.Hostname() != got.Hostname() {
			continue
		}
		// 将序列化后的回调进行比较，仅去除它们的端口部分
		want.Host, got.Host = want.Hostname(), got.Hostname()
		if want.String() == got.String() {
			return true
		}
	}
	return false
}

// Parse 解码并验证支持的公共客户端元数据个人资料
func Parse(raw []byte, clientID string) (Metadata, error) {
	var m Metadata
	if _, err := Identifier(clientID); err != nil || len(raw) == 0 || len(raw) > MaxDocumentBytes || !utf8.Valid(raw) {
		return m, apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.parse")
	}

	// 原始字节已通过 UTF-8 校验，此处允许把字符串中未配对的转义代理项读作替换字符
	var doc map[string]any
	if err := jsonv2.Unmarshal(raw, &doc, metadataDepthLimit, jsontext.AllowInvalidUTF8(true)); err != nil || doc == nil {
		return m, apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.parse")
	}

	// 核对文档声明的客户端身份，随后连同扩展字段一起检查私钥材料
	id, ok := doc["client_id"].(string)
	if !ok || id != clientID {
		return m, apperrors.ErrClientMetadataIdentity
	}
	if privateMaterial(doc) {
		return m, apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.parse")
	}

	// 所有校验通过后才返回可用于授权的客户端信息
	m.ClientID = id
	if err := validateMetadataKeys(doc); err != nil {
		return Metadata{}, err
	}
	if err := parseMetadataGrants(doc, &m); err != nil {
		return Metadata{}, err
	}
	if err := parseMetadataPresentation(doc, &m); err != nil {
		return Metadata{}, err
	}
	return m, nil
}

// validateMetadataKeys 检查公共客户端密钥和秘密约束条件
func validateMetadataKeys(doc map[string]any) error {
	for _, name := range []string{"client_secret", "client_secret_expires_at"} {
		if _, present := doc[name]; present {
			return apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.validate_metadata_keys")
		}
	}
	_, keys := doc["jwks"]
	_, keysURI := doc["jwks_uri"]
	if keys && keysURI {
		return apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.validate_metadata_keys")
	}

	// 内嵌密钥集限制条目数并检查每项的密钥类型，外部密钥集则校验 HTTPS 地址
	if keys {
		jwks, ok := doc["jwks"].(map[string]any)
		if !ok {
			return apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.validate_metadata_keys")
		}
		list, ok := jwks["keys"].([]any)
		if !ok || len(list) > 16 {
			return apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.validate_metadata_keys")
		}
		for _, key := range list {
			object, ok := key.(map[string]any)
			if !ok || object["kty"] == nil {
				return apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.validate_metadata_keys")
			}
		}
	}

	if keysURI {
		uri, ok := doc["jwks_uri"].(string)
		u, err := absoluteURL(uri)
		if !ok || err != nil || u.Scheme != "https" {
			return apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.validate_metadata_keys")
		}
	}
	return nil
}

// parseMetadataGrants 选择支持的认证方式，授权和设定作用域
func parseMetadataGrants(doc map[string]any, m *Metadata) error {
	if err := validateMetadataAuthMethods(doc); err != nil {
		return err
	}
	var err error
	grants := []string{"authorization_code"}
	if v, present := doc["grant_types"]; present {
		grants, err = stringList(v, 16)
		if err != nil {
			return err
		}
	}
	if !slices.Contains(grants, "authorization_code") {
		return apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.parse_metadata_grants")
	}

	// 刷新授权决定是否开放离线访问，显式声明响应类型时还必须支持授权码
	m.Refresh = slices.Contains(grants, "refresh_token")
	if v, present := doc["response_types"]; present {
		responses, err := stringList(v, 16)
		if err != nil || !slices.Contains(responses, "code") {
			return apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.parse_metadata_grants")
		}
	}
	return parseMetadataScopes(doc, m)
}

// validateMetadataAuthMethods 需要未认证的客户端，并排除共享密钥的使用
func validateMetadataAuthMethods(doc map[string]any) error {
	var err error
	methods := []string{"none"}
	if _, present := doc["token_endpoint_auth_methods_supported"]; present {
		methods, err = stringList(doc["token_endpoint_auth_methods_supported"], 16)
		if err != nil {
			return err
		}
	}

	// 文档同时给出单个认证方式和支持列表时，单个值必须出现在列表里
	if singular, present := doc["token_endpoint_auth_method"]; present {
		method, ok := singular.(string)
		if !ok || method == "" {
			return apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.validate_metadata_auth_methods")
		}
		if _, plural := doc["token_endpoint_auth_methods_supported"]; plural {
			if !slices.Contains(methods, method) {
				return apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.validate_metadata_auth_methods")
			}
		} else {
			methods = []string{method}
		}
	}

	for _, method := range methods {
		if strings.HasPrefix(method, "client_secret_") {
			return apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.validate_metadata_auth_methods")
		}
	}
	if !slices.Contains(methods, "none") {
		return apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.validate_metadata_auth_methods")
	}
	return nil
}

// parseMetadataScopes 将声明的作用域与支持的公共客户端个人资料进行交集检查
func parseMetadataScopes(doc map[string]any, m *Metadata) error {
	// 从服务实际支持的范围出发，只保留客户端请求的交集
	m.Scopes = oidcscope.Supported(m.Refresh)

	if v, present := doc["scope"]; present {
		scope, ok := v.(string)
		if !ok || len(scope) > 256 {
			return apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.parse_metadata_scopes")
		}
		requested := strings.Split(scope, " ")
		for _, s := range requested {
			if s == "" {
				return apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.parse_metadata_scopes")
			}
			for _, c := range s {
				if c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
					return apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.parse_metadata_scopes")
				}
			}
		}
		m.Scopes = slices.DeleteFunc(m.Scopes, func(s string) bool { return !slices.Contains(requested, s) })
	}

	if !slices.Contains(m.Scopes, "openid") {
		return apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.parse_metadata_scopes")
	}
	return nil
}

// parseMetadataPresentation 验证重定向地址、显示名称以及信息链接的有效性
func parseMetadataPresentation(doc map[string]any, m *Metadata) error {
	var err error
	var ok bool
	m.Redirects, err = stringList(doc["redirect_uris"], maxRedirects)
	if err != nil {
		return err
	}
	for _, uri := range m.Redirects {
		if Redirect(uri) != nil {
			return apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.parse_metadata_presentation")
		}
	}
	sort.Strings(m.Redirects)

	if name, present := doc["client_name"]; present {
		m.Name, ok = name.(string)
		if !ok || !displayName(m.Name) {
			return apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.parse_metadata_presentation")
		}
	}
	if m.Name == "" {
		// 客户端没有提供显示名称时取元数据地址的主机名，超长主机名改用通用名称
		u, _ := Identifier(m.ClientID)
		m.Name = u.Hostname()
		if len(m.Name) > 120 {
			m.Name = "Dynamic application"
		}
	}

	for key, target := range map[string]*string{"client_uri": &m.ClientURI, "policy_uri": &m.PolicyURI, "tos_uri": &m.TermsURI, "logo_uri": &m.LogoURI} {
		if v, present := doc[key]; present {
			uri, ok := v.(string)
			u, err := absoluteURL(uri)
			if !ok || err != nil || u.Scheme != "https" {
				return apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.parse_metadata_presentation")
			}
			*target = uri
		}
	}
	return nil
}

// displayName 验证应用的公开显示名称
func displayName(s string) bool {
	if s == "" || s != strings.TrimSpace(s) || utf8.RuneCountInString(s) > 120 {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return false
		}
	}
	return true
}

// stringList 验证一个有限的唯一字符串列表
func stringList(v any, maximum int) ([]string, error) {
	values, ok := v.([]any)
	if !ok || len(values) == 0 || len(values) > maximum {
		return nil, apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.string_list")
	}
	result := make([]string, 0, len(values))
	for _, v := range values {
		s, ok := v.(string)
		if !ok || s == "" || len(s) > MaxURLBytes || slices.Contains(result, s) {
			return nil, apperrors.WithContext(apperrors.ErrClientMetadataInvalid, "cimd.string_list")
		}
		result = append(result, s)
	}
	return result, nil
}

// privateMaterial 检测元数据值中是否包含私钥材料
func privateMaterial(value any) bool {
	switch v := value.(type) {
	case map[string]any:
		if _, jwk := v["kty"]; jwk {
			if v["kty"] == "oct" {
				return true
			}
			for _, name := range []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"} {
				if _, exists := v[name]; exists {
					return true
				}
			}
		}

		for _, child := range v {
			// 扩展字段也可能嵌套密钥，继续遍历对象和数组中的子值
			if privateMaterial(child) {
				return true
			}
		}
	case []any:
		if slices.ContainsFunc(v, privateMaterial) {
			return true
		}
	}
	return false
}
