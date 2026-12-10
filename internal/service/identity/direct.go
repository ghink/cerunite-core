package identity

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"go.gh.ink/json"
	"go.gh.ink/toolbox/data"
)

// DirectCredentials 携带所拥有的小程序的凭据
type DirectCredentials struct {
	// Purpose 将加密的载荷绑定到直接凭据格式
	Purpose string `json:"purpose"`
	// ConnectionID 将凭据绑定到平台连接
	ConnectionID string `json:"connection_id"`
	// AppID 将凭据绑定到平台应用
	AppID string `json:"app_id"`
	// AppSecret 包含所拥有的微信应用密钥
	AppSecret string `json:"app_secret,omitempty"`
	// PrivateKey 包含所拥有的支付宝应用签名密钥
	PrivateKey string `json:"private_key,omitempty"`
	// PublicKey 包含支付宝的信任响应验证密钥
	PublicKey string `json:"public_key,omitempty"`
}

// SealDirect 验证并加密平台连接的凭据
func SealDirect(c *Connection, v DirectCredentials) (string, error) {
	if err := validateDirectCredentials(c, v); err != nil {
		return "", err
	}

	v.Purpose = "mini-direct/v1"
	v.ConnectionID = c.ID
	v.AppID = c.AppID
	raw, err := json.Marshal(v)

	if err != nil {
		return "", err
	}

	return security.Seal(string(raw))
}

// hexSecret 验证十六进制密匙字符的有效性
func hexSecret(s string) (bool, error) {
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false, apperrors.ErrPlatformInput
		}
	}

	return true, nil
}

// OpenDirect 解密与平台连接绑定的凭据
func OpenDirect(c *Connection) (DirectCredentials, error) {
	var v DirectCredentials
	raw, err := security.Open(c.SealedCredentials)

	if err != nil || json.Unmarshal(
		[]byte(raw),
		&v,
	) != nil || v.Purpose != "mini-direct/v1" || v.ConnectionID != c.ID || v.AppID != c.AppID || c.AccessMode != "direct" {
		return v, apperrors.ErrPlatformUnavailable
	}

	return v, nil
}

// ExchangeDirectCode 使用配置好的平台验证代码
func ExchangeDirectCode(ctx context.Context, c *Connection, code string) (*MiniProgramIdentity, error) {
	if !platformValue(code) {
		return nil, apperrors.ErrPlatformInput
	}

	credentials, err := OpenDirect(c)

	if err != nil {
		return nil, err
	}

	// 直连模式用小程序自己的凭据兑换登录码，支付宝和微信分别走各自的接口
	if c.Platform == "alipay" {
		p, e := NewAlipayPlatform(c.AppID, []byte(credentials.PrivateKey), []byte(credentials.PublicKey))

		if e != nil {
			return nil, apperrors.WithCause(apperrors.ErrPlatformUnavailable, e)
		}

		return p.ExchangeDirectMiniCode(ctx, code)
	}

	if c.Platform != "wechat" {
		return nil, apperrors.ErrPlatformInput
	}

	return exchangeDirectWechat(ctx, c, credentials, code)
}

// ExchangeDirectMiniCode 验证一个支付宝代码并返回其范围化的身份信息
func (p *AlipayPlatform) ExchangeDirectMiniCode(ctx context.Context, code string) (*MiniProgramIdentity, error) {
	if !platformValue(code) {
		return nil, apperrors.ErrPlatformInput
	}

	var response struct {
		OpenID string `json:"open_id"`
		UserID string `json:"user_id"`
	}

	if err := p.call(ctx, "alipay.system.oauth.token", "", nil, map[string]string{"grant_type": "authorization_code", "code": code}, &response); err != nil {
		return nil, err
	}

	return alipaySubject(p.appID, response.OpenID, response.UserID)
}

// directPlatformClient 为来自共享平台连接池的小程序交易所提供服务
var directPlatformClient = platformHTTPClient()

// exchangeDirectWechat 验证受限制的代码响应及其应用级主体
func exchangeDirectWechat(ctx context.Context, c *Connection, credentials DirectCredentials, code string) (*MiniProgramIdentity, error) {
	endpoint := data.StrConcat(wechatAPIOrigin, "/sns/jscode2session?", url.Values{
		"appid":      {c.AppID},
		"secret":     {credentials.AppSecret},
		"js_code":    {code},
		"grant_type": {"authorization_code"},
	}.Encode())
	raw, err := platformRequest(ctx, directPlatformClient, http.MethodGet, endpoint, "", nil)

	if err != nil {
		return nil, err
	}

	var result struct {
		OpenID     string `json:"openid"`
		SessionKey string `json:"session_key"`
	}

	if err := wechatResponse(raw, &result); err != nil {
		return nil, err
	}

	// 在返回验证后的身份之前，需要有效的会话密钥和主体
	sessionKey, err := base64.StdEncoding.DecodeString(result.SessionKey)

	if err != nil || len(sessionKey) != 16 || result.OpenID == "" || len(result.OpenID) > 128 || strings.ContainsAny(result.OpenID, "\x00\r\n") {
		return nil, apperrors.ErrPlatformRejected
	}

	return &MiniProgramIdentity{AppSubject: Subject{Platform: "wechat", Namespace: c.AppID, Kind: "openid", Value: result.OpenID}}, nil
}
