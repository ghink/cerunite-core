package identity

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"go.gh.ink/json"
	"go.gh.ink/toolbox/data"
)

// wechatAPIOrigin 这是每个服务器交换使用的官方微信 API 来源
var wechatAPIOrigin = "https://api.weixin.qq.com"

// WechatComponent 通过安装中委托的微信平台交换凭据
type WechatComponent struct {
	appID, secret, callbackToken string
	aesKey                       []byte
	http                         *http.Client
}

// NewWechatComponent 创建微信第三方平台客户端
func NewWechatComponent(appID, secret, callbackToken, encodingAESKey string) (*WechatComponent, error) {
	key, err := base64.StdEncoding.DecodeString(data.StrConcat(encodingAESKey, "="))

	if !platformAppID(appID) || !platformValue(secret) || !platformValue(callbackToken) || len(encodingAESKey) != 43 || err != nil || len(key) != 32 {
		return nil, apperrors.ErrPlatformInput
	}

	return &WechatComponent{appID: appID, secret: secret, callbackToken: callbackToken, aesKey: key, http: platformHTTPClient()}, nil
}

// AppID 返回平台应用标识符
func (c *WechatComponent) AppID() string { return c.appID }

// WechatAccessToken 包含微信组件访问令牌及其有效期
type WechatAccessToken struct {
	// Token 包含组件访问凭据
	Token string
	// ExpiresAt 记录凭据组件的过期时间
	ExpiresAt time.Time
}

// WechatGrant 包含委托的微信授权和刷新凭据
type WechatGrant struct {
	// AppID 标识委托的应用
	AppID string `json:"app_id"`
	// AccessToken 包含委托的访问凭据
	AccessToken string `json:"access_token"`
	// RefreshToken 包含委托的刷新凭据
	RefreshToken string `json:"refresh_token"`
	// ExpiresAt 记录委托访问凭据的到期时间
	ExpiresAt time.Time `json:"expires_at"`
}

// call 发送一个受限制的微信 API 请求，并验证其封装数据
func (c *WechatComponent) call(ctx context.Context, path, token string, payload any, dst any) error {
	endpoint := data.StrConcat(wechatAPIOrigin, path)

	if token != "" {
		if !platformValue(token) {
			return apperrors.ErrPlatformInput
		}

		endpoint = data.StrConcat(endpoint, "?", url.Values{"component_access_token": {token}}.Encode())
	}

	body, err := json.Marshal(payload)

	if err != nil {
		return apperrors.ErrPlatformInput
	}

	raw, err := platformRequest(ctx, c.http, http.MethodPost, endpoint, "application/json", body)

	if err != nil {
		return err
	}

	return wechatResponse(raw, dst)
}

// wechatResponse 验证微信 API 响应封装
func wechatResponse(raw []byte, dst any) error {
	fields, err := platformObject(raw)

	if err != nil {
		return err
	}

	if grant, exists := fields["authorization_info"]; exists {
		if _, err := platformObject(grant); err != nil {
			return err
		}
	}

	var result struct {
		Code int `json:"errcode"`
	}

	if json.Unmarshal(raw, &result) != nil || result.Code != 0 || json.Unmarshal(raw, dst) != nil {
		return apperrors.ErrPlatformRejected
	}

	return nil
}

// ComponentToken 加载或更新微信组件访问令牌
func (c *WechatComponent) ComponentToken(ctx context.Context, verifyTicket string) (*WechatAccessToken, error) {
	if !platformValue(verifyTicket) {
		return nil, apperrors.ErrPlatformInput
	}

	var result struct {
		Token string `json:"component_access_token"`
		TTL   int    `json:"expires_in"`
	}
	started := time.Now()
	err := c.call(ctx, "/cgi-bin/component/api_component_token", "", map[string]string{
		"component_appid": c.appID, "component_appsecret": c.secret, "component_verify_ticket": verifyTicket,
	}, &result)

	if err != nil {
		return nil, err
	}

	if !platformValue(result.Token) || result.TTL < 60 || result.TTL > 24*60*60 {
		return nil, apperrors.ErrPlatformRejected
	}

	return &WechatAccessToken{Token: result.Token, ExpiresAt: started.Add(time.Duration(result.TTL) * time.Second)}, nil
}

// AuthorisationURL 构建平台授权地址
func (c *WechatComponent) AuthorisationURL(ctx context.Context, componentToken, callback, state string) (string, error) {
	redirect, err := platformCallback(callback, state)

	if err != nil || !platformValue(componentToken) {
		return "", apperrors.ErrPlatformInput
	}

	var result struct {
		Code string `json:"pre_auth_code"`
		TTL  int    `json:"expires_in"`
	}

	if err := c.call(ctx, "/cgi-bin/component/api_create_preauthcode", componentToken, map[string]string{"component_appid": c.appID}, &result); err != nil {
		return "", err
	}

	if !platformValue(result.Code) || result.TTL < 60 {
		return "", apperrors.ErrPlatformRejected
	}

	return data.StrConcat("https://mp.weixin.qq.com/cgi-bin/componentloginpage?", url.Values{
		"component_appid": {c.appID}, "pre_auth_code": {result.Code}, "redirect_uri": {redirect}, "auth_type": {"2"},
	}.Encode()), nil
}

// ExchangeAuthorisationCode 交换平台授权代码以进行授权授予
func (c *WechatComponent) ExchangeAuthorisationCode(ctx context.Context, componentToken, code string) (*WechatGrant, error) {
	if !platformValue(componentToken) || !platformValue(code) {
		return nil, apperrors.ErrPlatformInput
	}

	var result struct {
		Grant struct {
			AppID        string `json:"authorizer_appid"`
			AccessToken  string `json:"authorizer_access_token"`
			RefreshToken string `json:"authorizer_refresh_token"`
			TTL          int    `json:"expires_in"`
		} `json:"authorization_info"`
	}
	started := time.Now()

	if err := c.call(
		ctx,
		"/cgi-bin/component/api_query_auth",
		componentToken,
		map[string]string{"component_appid": c.appID, "authorization_code": code},
		&result,
	); err != nil {
		return nil, err
	}

	g := result.Grant

	// 先核对授权方的应用标识和令牌，再把返回的有效期换算成过期时间
	if !platformAppID(g.AppID) || !platformValue(g.AccessToken) || !platformValue(g.RefreshToken) || g.TTL < 60 || g.TTL > 24*60*60 {
		return nil, apperrors.ErrPlatformRejected
	}

	return &WechatGrant{AppID: g.AppID, AccessToken: g.AccessToken, RefreshToken: g.RefreshToken, ExpiresAt: started.Add(time.Duration(g.TTL) * time.Second)}, nil
}

// RefreshDelegatedAuthorisation 刷新平台委托授权
func (c *WechatComponent) RefreshDelegatedAuthorisation(ctx context.Context, componentToken, appID, refreshToken string) (*WechatGrant, error) {
	if !platformAppID(appID) || !platformValue(componentToken) || !platformValue(refreshToken) {
		return nil, apperrors.ErrPlatformInput
	}

	var result struct {
		Token   string `json:"authorizer_access_token"`
		Refresh string `json:"authorizer_refresh_token"`
		TTL     int    `json:"expires_in"`
	}
	started := time.Now()

	if err := c.call(ctx, "/cgi-bin/component/api_authorizer_token", componentToken, map[string]string{
		"component_appid": c.appID, "authorizer_appid": appID, "authorizer_refresh_token": refreshToken,
	}, &result); err != nil {
		return nil, err
	}

	// 新的访问令牌、刷新令牌和有效期都通过校验后，才接受平台返回的轮换结果
	if !platformValue(result.Token) || !platformValue(result.Refresh) || result.TTL < 60 || result.TTL > 24*60*60 {
		return nil, apperrors.ErrPlatformRejected
	}

	return &WechatGrant{
		AppID:        appID,
		AccessToken:  result.Token,
		RefreshToken: result.Refresh,
		ExpiresAt:    started.Add(time.Duration(result.TTL) * time.Second),
	}, nil
}

// ExchangeMiniCode 将微信小程序代码与其应用级身份进行交换
func (c *WechatComponent) ExchangeMiniCode(ctx context.Context, componentToken, appID, code string) (*MiniProgramIdentity, error) {
	if !platformAppID(appID) || !platformValue(componentToken) || !platformValue(code) {
		return nil, apperrors.ErrPlatformInput
	}

	endpoint := data.StrConcat(wechatAPIOrigin, "/sns/component/jscode2session?", url.Values{
		"appid": {appID}, "js_code": {code}, "grant_type": {"authorization_code"},
		"component_appid": {c.appID}, "component_access_token": {componentToken},
	}.Encode())
	raw, err := platformRequest(ctx, c.http, http.MethodGet, endpoint, "", nil)

	if err != nil {
		return nil, err
	}

	var result struct {
		OpenID string `json:"openid"`
	}

	if err := wechatResponse(raw, &result); err != nil {
		return nil, err
	}

	subject := Subject{Platform: "wechat", Namespace: appID, Kind: "openid", Value: result.OpenID}

	// 把平台响应转换为应用内的身份标识，再检查这份身份是否完整
	if subject.Validate() != nil {
		return nil, apperrors.ErrPlatformRejected
	}

	return &MiniProgramIdentity{AppSubject: subject}, nil
}

// wechatTimestamp 验证并解析微信回调时间戳
func wechatTimestamp(raw string, now time.Time, maxAge time.Duration) (int64, error) {
	n, err := strconv.ParseInt(raw, 10, 64)

	if err != nil || strconv.FormatInt(n, 10) != raw || n < now.Add(-maxAge).Unix() || n > now.Add(2*time.Minute).Unix() {
		return 0, apperrors.ErrPlatformSignature
	}

	return n, nil
}
