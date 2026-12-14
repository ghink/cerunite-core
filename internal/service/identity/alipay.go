package identity

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"unicode/utf8"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"go.gh.ink/toolbox/data"
)

// AlipayPlatform 以 RSA2 公钥模式验证请求和响应签名
type AlipayPlatform struct {
	appID      string
	privateKey *rsa.PrivateKey
	publicKey  *rsa.PublicKey
	http       *http.Client
}

// NewAlipayPlatform 验证 RSA 密钥并创建支付宝平台客户端
func NewAlipayPlatform(appID string, privatePEM, publicPEM []byte) (*AlipayPlatform, error) {
	if !platformAppID(appID) {
		return nil, platformField(apperrors.ErrFieldText, "app_id")
	}
	if len(privatePEM) > 32<<10 {
		return nil, apperrors.WithFieldByteRange(apperrors.WithCause(apperrors.ErrFieldTextLength, apperrors.ErrPlatformInput), "private_key", 1, 32<<10)
	}
	if len(publicPEM) > 16<<10 {
		return nil, apperrors.WithFieldByteRange(apperrors.WithCause(apperrors.ErrFieldTextLength, apperrors.ErrPlatformInput), "public_key", 1, 16<<10)
	}

	// 解码安装签名密钥
	privateBlock, rest := pem.Decode(privatePEM)
	if privateBlock == nil || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, platformField(apperrors.ErrFieldText, "private_key")
	}
	var private *rsa.PrivateKey
	switch privateBlock.Type {
	case "RSA PRIVATE KEY":
		private, _ = x509.ParsePKCS1PrivateKey(privateBlock.Bytes)
	case "PRIVATE KEY":
		parsed, _ := x509.ParsePKCS8PrivateKey(privateBlock.Bytes)
		private, _ = parsed.(*rsa.PrivateKey)
	}
	if private == nil || private.N.BitLen() < 2048 || private.N.BitLen() > 8192 || private.Validate() != nil {
		return nil, platformField(apperrors.ErrFieldText, "private_key")
	}

	// 解码平台响应验证密钥
	publicBlock, rest := pem.Decode(publicPEM)
	if publicBlock == nil || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, platformField(apperrors.ErrFieldText, "public_key")
	}
	var public *rsa.PublicKey
	switch publicBlock.Type {
	case "RSA PUBLIC KEY":
		public, _ = x509.ParsePKCS1PublicKey(publicBlock.Bytes)
	case "PUBLIC KEY":
		parsed, _ := x509.ParsePKIXPublicKey(publicBlock.Bytes)
		public, _ = parsed.(*rsa.PublicKey)
	}

	if public == nil || public.N.BitLen() < 2048 || public.N.BitLen() > 8192 || public.E < 3 || public.E%2 == 0 {
		return nil, platformField(apperrors.ErrFieldText, "public_key")
	}
	if private.PublicKey.N.Cmp(public.N) == 0 && private.PublicKey.E == public.E {
		return nil, platformField(apperrors.ErrFieldIncompatible, "public_key")
	}
	return &AlipayPlatform{appID: appID, privateKey: private, publicKey: public, http: platformHTTPClient()}, nil
}

// AppID 返回平台应用标识符
func (p *AlipayPlatform) AppID() string { return p.appID }

// AuthorisationURL 构建平台授权地址
func (p *AlipayPlatform) AuthorisationURL(callback, state string) (string, error) {
	redirect, err := platformCallback(callback, state)
	if err != nil {
		return "", err
	}
	return data.StrConcat("https://openauth.alipay.com/oauth2/appToAppAuth.htm?", url.Values{
		"app_id": {p.appID}, "redirect_uri": {redirect},
	}.Encode()), nil
}

// alipayCanonical 构建规范的支付宝请求签名输入
func alipayCanonical(values map[string]string, notification bool) string {
	keys := make([]string, 0, len(values))
	for key, value := range values {
		if key != "sign" && !(notification && key == "sign_type") && value != "" {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, data.StrConcat(key, "=", values[key]))
	}
	return strings.Join(parts, "&")
}

// verify 验证支付宝的响应签名
func (p *AlipayPlatform) verify(raw []byte, signature string) bool {
	sig, err := base64.StdEncoding.Strict().DecodeString(signature)
	if err != nil || len(sig) != p.publicKey.Size() {
		return false
	}
	digest := sha256.Sum256(raw)
	return rsa.VerifyPKCS1v15(p.publicKey, crypto.SHA256, digest[:], sig) == nil
}

// AlipayGrant 包含委托的支付宝授权和授予的应用标识符
type AlipayGrant struct {
	// AppID 标识授予委托的应用
	AppID string `json:"app_id"`
	// Token 授权代表委托应用程序进行调用
	Token string `json:"token"`
	// RefreshToken 更新委托的授权
	RefreshToken string `json:"refresh_token"`
}

// ExchangeAuthorisationCode 用支付宝授权码换取授权信息
func (p *AlipayPlatform) ExchangeAuthorisationCode(ctx context.Context, code string) (*AlipayGrant, error) {
	if !platformValue(code) {
		return nil, apperrors.ErrPlatformInput
	}
	business := map[string]string{"grant_type": "authorization_code", "code": code}

	var response struct {
		AppID        string `json:"auth_app_id"`
		Token        string `json:"app_auth_token"`
		RefreshToken string `json:"app_refresh_token"`
	}
	if err := p.call(ctx, "alipay.open.auth.token.app", "", business, nil, &response); err != nil {
		return nil, err
	}
	if !platformAppID(response.AppID) || !platformValue(response.Token) || !platformValue(response.RefreshToken) {
		return nil, apperrors.ErrPlatformRejected
	}
	return &AlipayGrant{AppID: response.AppID, Token: response.Token, RefreshToken: response.RefreshToken}, nil
}

// AlipayGrantStatus 包含支付宝授权的验证后的实时状态
type AlipayGrantStatus struct {
	// AppID 标识委托的应用
	AppID string
	// Valid 报告平台是否仍然接受该授权
	Valid bool
	// Methods 列出授权所允许的 API 方法
	Methods []string
}

// CheckDelegatedAuthorisation 查询支付宝的授权状态
func (p *AlipayPlatform) CheckDelegatedAuthorisation(ctx context.Context, token string) (*AlipayGrantStatus, error) {
	if !platformValue(token) {
		return nil, apperrors.ErrPlatformInput
	}

	var response struct {
		AppID   string   `json:"auth_app_id"`
		Status  string   `json:"status"`
		Methods []string `json:"auth_methods"`
	}
	if err := p.call(ctx, "alipay.open.auth.token.app.query", "", map[string]string{"app_auth_token": token}, nil, &response); err != nil {
		return nil, err
	}
	if !platformAppID(response.AppID) || response.Status != "valid" && response.Status != "invalid" {
		return nil, apperrors.ErrPlatformRejected
	}
	return &AlipayGrantStatus{AppID: response.AppID, Valid: response.Status == "valid", Methods: response.Methods}, nil
}

// ExchangeMiniCode 将小程序代码与其平台身份进行交换
func (p *AlipayPlatform) ExchangeMiniCode(ctx context.Context, appID, token, code string) (*MiniProgramIdentity, error) {
	if !platformAppID(appID) || !platformValue(token) || !platformValue(code) {
		return nil, apperrors.ErrPlatformInput
	}
	grant, err := p.CheckDelegatedAuthorisation(ctx, token)
	if err != nil {
		return nil, err
	}
	if grant.AppID != appID || !grant.Valid {
		return nil, apperrors.ErrPlatformRejected
	}

	var response struct {
		OpenID string `json:"open_id"`
		UserID string `json:"user_id"`
	}
	// 将用户代码与顶层授权参数和委托令牌进行交换
	if err := p.call(ctx, "alipay.system.oauth.token", token, nil,
		map[string]string{"grant_type": "authorization_code", "code": code}, &response); err != nil {
		return nil, err
	}

	return alipaySubject(appID, response.OpenID, response.UserID)
}

// alipaySubject 选择由支付宝返回的应用级身份
func alipaySubject(appID, openID, userID string) (*MiniProgramIdentity, error) {
	kind, value := "openid", openID
	if value == "" {
		kind, value = "user_id", userID
	}

	subject := Subject{Platform: "alipay", Namespace: appID, Kind: kind, Value: value}
	if err := subject.Validate(); err != nil {
		return nil, apperrors.WithCause(apperrors.ErrPlatformRejected, err)
	}
	return &MiniProgramIdentity{AppSubject: subject}, nil
}

// VerifyNotification 验证解码后的支付宝通知字段的签名
func (p *AlipayPlatform) VerifyNotification(form url.Values) (map[string]string, error) {
	if len(form) == 0 || len(form) > 100 {
		return nil, apperrors.ErrPlatformSignature
	}
	values := make(map[string]string, len(form))
	total := 0

	// 将回调表单整理成可唯一取值的签名字段，并限制参与验证的数据总量
	for key, entries := range form {
		if len(entries) != 1 || key == "" || strings.ContainsAny(key, "&=\x00\r\n") || !utf8.ValidString(key) || !utf8.ValidString(entries[0]) {
			return nil, apperrors.ErrPlatformSignature
		}
		total += len(key) + len(entries[0])
		if total > wechatCallbackLimit {
			return nil, apperrors.ErrPlatformSignature
		}
		values[key] = entries[0]
	}

	if values["sign_type"] != "RSA2" || !p.verify([]byte(alipayCanonical(values, true)), values["sign"]) {
		return nil, apperrors.ErrPlatformSignature
	}
	delete(values, "sign")
	delete(values, "sign_type")
	return values, nil
}
