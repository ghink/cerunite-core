package identity

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httpfault"

	"github.com/lib/pq"
	"go.gh.ink/toolbox/data"
)

type platformTransport func(*http.Request) (*http.Response, error)

// RoundTrip 提供配置的隔离 HTTP 传输响应
func (f platformTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// platformReply 构建可控的平台 HTTP 响应
func platformReply(body string) *http.Response {
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}
}

// wechatFixture 使用隔离的测试数据凭据创建一个微信组件
func wechatFixture(t *testing.T) *WechatComponent {
	t.Helper()
	c, err := NewWechatComponent("wxcomponent", "component-secret", "callback-secret", base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{31}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// encryptedWechat 使用测试数据组件中的凭据签署一个合成的回调
func encryptedWechat(t *testing.T, c *WechatComponent, plain, receiver string, now time.Time) (url.Values, []byte) {
	t.Helper()
	credentials := testutil.WechatCallbackCredentials{AppID: c.appID, Token: c.callbackToken, Key: c.aesKey}
	return credentials.Sign(t, plain, receiver, now)
}

// wechatCallbackFixture 持有有效的签名回调以及用于生成无效回调的输入
type wechatCallbackFixture struct {
	t         *testing.T
	component *WechatComponent
	plain     string
	query     url.Values
	envelope  []byte
	now       time.Time
}

// encrypted 为测试数据组件和接收者生成另一份纯文档
func (f *wechatCallbackFixture) encrypted(plain, receiver string, at time.Time) (url.Values, []byte) {
	return encryptedWechat(f.t, f.component, plain, receiver, at)
}

// envelopeCases 使用无效的签名、接收者、应用或签名时间构建回调
func (f *wechatCallbackFixture) envelopeCases() map[string]func() (url.Values, []byte) {
	appID := f.component.appID
	return map[string]func() (url.Values, []byte){
		"wrong signature": func() (url.Values, []byte) {
			q := f.query.Clone()
			q.Set("msg_signature", strings.Repeat("0", 40))
			return q, f.envelope
		},
		"wrong receiver": func() (url.Values, []byte) { return f.encrypted(f.plain, "another-component", f.now) },
		"wrong outer app": func() (url.Values, []byte) {
			return f.query, bytes.Replace(f.envelope, []byte(appID), []byte("other-app"), 1)
		},
		"wrong inner app": func() (url.Values, []byte) {
			return f.encrypted(strings.ReplaceAll(f.plain, appID, "other-app"), appID, f.now)
		},

		// 在规定的窗口或计数范围内之外进行签名
		"stale signature":  func() (url.Values, []byte) { return f.encrypted(f.plain, appID, f.now.Add(-25*time.Hour)) },
		"future signature": func() (url.Values, []byte) { return f.encrypted(f.plain, appID, f.now.Add(3*time.Minute)) },
		"duplicate signature": func() (url.Values, []byte) {
			q := f.query.Clone()
			q.Add("msg_signature", f.query.Get("msg_signature"))
			return q, f.envelope
		},
		"missing signature": func() (url.Values, []byte) { q := f.query.Clone(); q.Del("msg_signature"); return q, f.envelope },
	}
}

// documentCases 构建已签名的回调，其中解密后的文档必须被拒绝
func (f *wechatCallbackFixture) documentCases() map[string]func() (url.Values, []byte) {
	appID := f.component.appID
	return map[string]func() (url.Values, []byte){
		"duplicate XML": func() (url.Values, []byte) {
			return f.encrypted(strings.Replace(f.plain, "</xml>", "<InfoType>unauthorized</InfoType></xml>", 1), appID, f.now)
		},
		"doctype": func() (url.Values, []byte) {
			return f.encrypted(data.StrConcat("<!DOCTYPE xml>", f.plain), appID, f.now)
		},
		"nested XML": func() (url.Values, []byte) {
			return f.encrypted(strings.Replace(f.plain, "<ComponentVerifyTicket>", "<ComponentVerifyTicket><nested/>", 1), appID, f.now)
		},
		"oversized XML": func() (url.Values, []byte) { return f.query, bytes.Repeat([]byte{' '}, wechatCallbackLimit+1) },
		"old event": func() (url.Values, []byte) {
			current := strconv.FormatInt(f.now.Unix(), 10)
			old := strconv.FormatInt(f.now.Add(-25*time.Hour).Unix(), 10)
			return f.encrypted(strings.Replace(f.plain, current, old, 1), appID, f.now)
		},
	}
}

// TestWechatEncryptedCallbacks 验证已签名回调的接受情况以及每一个被拒绝的变体
func TestWechatEncryptedCallbacks(t *testing.T) {
	c := wechatFixture(t)
	now := time.Unix(1800000000, 0)
	ticket := "<ComponentVerifyTicket>tick<![CDATA[et-]]>secret</ComponentVerifyTicket>"
	f := &wechatCallbackFixture{t: t, component: c, plain: testutil.WechatEventXML(c.appID, now, "component_verify_ticket", ticket), now: now}
	f.query, f.envelope = f.encrypted(f.plain, c.appID, now)

	// 接受具有稳定标识符的有效事件，允许在多次重试中继续使用
	event, err := c.VerifyEvent(f.query, f.envelope, now)
	if err != nil || event.Kind != "component_verify_ticket" || event.VerifyTicket != "ticket-secret" || len(event.ID) != 64 || !event.CreatedAt.Equal(now) {
		t.Fatalf("valid callback failed: %+v %v", event, err)
	}
	duplicate, err := c.VerifyEvent(f.query, f.envelope, now)
	if err != nil || duplicate.ID != event.ID {
		t.Fatal("retries must have a stable deduplication ID")
	}
	qEcho, _ := f.encrypted("echo-value", c.appID, now)
	if echo, err := c.VerifyCallbackURL(qEcho, now); err != nil || echo != "echo-value" {
		t.Fatal("URL verification failed")
	}

	// 拒绝所有无效的信封和文件
	cases := f.envelopeCases()
	maps.Copy(cases, f.documentCases())
	for name, fixture := range cases {
		t.Run(name, func(t *testing.T) {
			q2, raw := fixture()
			if event, err := c.VerifyEvent(q2, raw, now); err == nil || event != nil {
				t.Fatal("invalid callback accepted")
			}
		})
	}

	for _, kind := range []string{"authorized", "updateauthorized", "unauthorized"} {
		body := testutil.WechatEventXML(c.appID, now, kind, "<AuthorizerAppid>wxcustomer</AuthorizerAppid>")
		q2, raw := f.encrypted(body, c.appID, now)
		got, err := c.VerifyEvent(q2, raw, now)
		if err != nil || got.AppID != "wxcustomer" || got.Kind != kind {
			t.Fatalf("grant event failed: %v", err)
		}
	}
}

// wechatAPIFixture 记录委托的请求并响应受控平台回复
type wechatAPIFixture struct {
	t         *testing.T
	component *WechatComponent
	paths     []string
}

// RoundTrip 验证一个委托的请求，并返回其受控的回复
func (f *wechatAPIFixture) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" || r.URL.Host != "api.weixin.qq.com" {
		f.t.Fatal("untrusted platform endpoint")
	}
	f.paths = append(f.paths, r.URL.Path)
	if strings.Contains(r.URL.Path, "jscode2session") {
		return f.miniReply(r), nil
	}

	var body map[string]string
	if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&body) != nil || body["component_appid"] != f.component.appID {
		f.t.Fatal("invalid component request")
	}
	if !strings.HasSuffix(r.URL.Path, "api_component_token") && r.URL.Query().Get("component_access_token") != "component-token" {
		f.t.Fatal("component token missing")
	}
	return f.componentReply(r.URL.Path, body), nil
}

// miniReply 验证委托的小程序代码交换
func (f *wechatAPIFixture) miniReply(r *http.Request) *http.Response {
	q := r.URL.Query()
	bound := q.Get("appid") == "wxcustomer" && q.Get("js_code") == "native-code" && q.Get("component_appid") == f.component.appID
	if r.Method != "GET" || !bound || q.Get("component_access_token") != "component-token" {
		f.t.Fatal("unbound mini login exchange")
	}
	return platformReply(`{"openid":"app-openid","session_key":"must-not-leak","unionid":"must-not-merge"}`)
}

// componentReply 验证一个组件 API 请求体并返回其回复
func (f *wechatAPIFixture) componentReply(path string, body map[string]string) *http.Response {
	switch path {
	case "/cgi-bin/component/api_component_token":
		if body["component_verify_ticket"] != "ticket" || body["component_appsecret"] != f.component.secret {
			f.t.Fatal("wrong component credentials")
		}
		return platformReply(`{"component_access_token":"component-token","expires_in":7200}`)
	case "/cgi-bin/component/api_create_preauthcode":
		return platformReply(`{"pre_auth_code":"pre-auth","expires_in":600}`)

	case "/cgi-bin/component/api_query_auth":
		if body["authorization_code"] != "customer-grant-code" {
			f.t.Fatal("wrong authorisation code")
		}
		return platformReply(data.StrConcat(
			`{"authorization_info":{"authorizer_appid":"wxcustomer","authorizer_access_token":"customer-access",`,
			`"authorizer_refresh_token":"customer-refresh","expires_in":7200}}`,
		))
	case "/cgi-bin/component/api_authorizer_token":
		if body["authorizer_appid"] != "wxcustomer" || body["authorizer_refresh_token"] != "customer-refresh" {
			f.t.Fatal("wrong refresh binding")
		}
		return platformReply(`{"authorizer_access_token":"new-access","authorizer_refresh_token":"new-refresh","expires_in":7200}`)
	}

	f.t.Fatalf("unexpected endpoint %s", path)
	return nil
}

// TestWechatDelegatedAPIs 验证委托的微信交流账号及其凭据绑定情况
func TestWechatDelegatedAPIs(t *testing.T) {
	c := wechatFixture(t)
	f := &wechatAPIFixture{t: t, component: c}
	c.http.Transport = f
	ctx := context.Background()
	access, err := c.ComponentToken(ctx, "ticket")
	if err != nil || access.Token != "component-token" || time.Until(access.ExpiresAt) < time.Hour {
		t.Fatal("component token exchange failed", err)
	}

	// 构建带有状态绑定的授权地址
	link, err := c.AuthorisationURL(ctx, access.Token, "https://api.example.com/platform/wechat/return", strings.Repeat("s", 43))
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(link)
	redirect, _ := url.Parse(u.Query().Get("redirect_uri"))
	if u.Host != "mp.weixin.qq.com" || u.Query().Get("auth_type") != "2" || redirect.Query().Get("state") != strings.Repeat("s", 43) {
		t.Fatal("authorisation URL lost AppID or state binding")
	}

	// 使用客户的授权、刷新并获取资源
	grant, err := c.ExchangeAuthorisationCode(ctx, access.Token, "customer-grant-code")
	if err != nil || grant.AppID != "wxcustomer" {
		t.Fatal("grant failed", err)
	}
	refreshed, err := c.RefreshDelegatedAuthorisation(ctx, access.Token, grant.AppID, grant.RefreshToken)
	if err != nil || refreshed.RefreshToken != "new-refresh" {
		t.Fatal("refresh failed", err)
	}
	mini, err := c.ExchangeMiniCode(ctx, access.Token, grant.AppID, "native-code")
	if err != nil || mini.AppSubject.Namespace != grant.AppID || mini.AppSubject.Value != "app-openid" {
		t.Fatal("mini exchange failed or merged an unverified alias", err)
	}
	serialised, _ := json.Marshal(mini)
	if bytes.Contains(serialised, []byte("must-not-")) || len(f.paths) != 5 {
		t.Fatal("platform secret leaked")
	}
}

// alipayFixture 使用隔离的测试数据创建支付宝客户端
func alipayFixture(t *testing.T) (*AlipayPlatform, *rsa.PrivateKey) {
	t.Helper()
	appKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	platformKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	private := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(appKey)})
	public := pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&platformKey.PublicKey)})
	p, err := NewAlipayPlatform("2026000001", private, public)
	if err != nil {
		t.Fatal(err)
	}
	return p, platformKey
}

// alipaySigned 签署支付宝响应包中的测试数据
func alipaySigned(t *testing.T, key *rsa.PrivateKey, raw string) string {
	t.Helper()
	hash := sha256.Sum256([]byte(raw))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(signature)
}

// alipayReply 构建签名的支付宝 HTTP 响应测试数据
func alipayReply(t *testing.T, key *rsa.PrivateKey, method, raw string) *http.Response {
	t.Helper()
	sig, _ := json.Marshal(alipaySigned(t, key, raw))
	return platformReply(data.StrConcat(`{"`, strings.ReplaceAll(method, ".", "_"), `_response":`, raw, `,"sign":`, string(sig), `}`))
}

// alipayRequestValues 验证网关端点、请求签名，并返回表单值
func alipayRequestValues(t *testing.T, p *AlipayPlatform, r *http.Request) map[string]string {
	t.Helper()
	if r.URL.String() != "https://openapi.alipay.com/gateway.do" || r.Method != "POST" || r.ParseForm() != nil {
		t.Fatal("unexpected endpoint")
	}
	values := map[string]string{}
	for key := range r.PostForm {
		values[key] = r.PostForm.Get(key)
	}

	sig, _ := base64.StdEncoding.DecodeString(values["sign"])
	hash := sha256.Sum256([]byte(alipayCanonical(values, false)))
	signed := rsa.VerifyPKCS1v15(&p.privateKey.PublicKey, crypto.SHA256, hash[:], sig) == nil
	if values["app_id"] != p.appID || values["sign_type"] != "RSA2" || !signed {
		t.Fatal("bad request signature or application binding")
	}
	return values
}

// alipayAPIFixture 验证已签名的分发请求，并响应已签名的平台回复
type alipayAPIFixture struct {
	t        *testing.T
	platform *AlipayPlatform
	key      *rsa.PrivateKey
	requests int
}

// RoundTrip 验证一个已签名的网关请求，并返回其签名的回复
func (f *alipayAPIFixture) RoundTrip(r *http.Request) (*http.Response, error) {
	f.requests++
	values := alipayRequestValues(f.t, f.platform, r)
	method := values["method"]
	switch method {
	case "alipay.open.auth.token.app":
		f.verifyGrant(values["biz_content"])
		return alipayReply(f.t, f.key, method, data.StrConcat(
			`{"code":"10000","auth_app_id":"2026000099","app_auth_token":"app-token",`,
			`"app_refresh_token":"app-refresh","expires_in":0}`,
		)), nil

	case "alipay.open.auth.token.app.query":
		if !strings.Contains(values["biz_content"], `"app_auth_token":"app-token"`) {
			f.t.Fatal("wrong query token")
		}
		const status = `{ "code" : "10000", "auth_app_id":"2026000099", "status":"valid", "auth_methods":["alipay.system.oauth.token"] }`
		return alipayReply(f.t, f.key, method, status), nil

	case "alipay.system.oauth.token":
		delegated := values["grant_type"] == "authorization_code" && values["app_auth_token"] == "app-token"
		if values["biz_content"] != "" || values["code"] != "native-code" || !delegated {
			f.t.Fatal("native code must be top-level and delegated")
		}
		const subject = `{"open_id":"scoped-openid","user_id":"2088legacy","union_id":"do-not-auto-merge","access_token":"do-not-expose"}`
		return alipayReply(f.t, f.key, method, subject), nil
	}

	f.t.Fatal("unexpected Alipay method")
	return nil, nil
}

// verifyGrant 验证授权请求的业务参数
func (f *alipayAPIFixture) verifyGrant(content string) {
	var business map[string]string
	if json.Unmarshal([]byte(content), &business) != nil {
		f.t.Fatal("invalid business parameters")
	}
	if business["grant_type"] != "authorization_code" || business["code"] != "app-auth-code" {
		f.t.Fatal("invalid grant parameters")
	}
}

// TestAlipaySignedDelegation 验证已签署 delegated 支付宝 交换和应用的绑定关系
func TestAlipaySignedDelegation(t *testing.T) {
	p, platformKey := alipayFixture(t)
	f := &alipayAPIFixture{t: t, platform: p, key: platformKey}
	p.http.Transport = f
	ctx := context.Background()
	grant, err := p.ExchangeAuthorisationCode(ctx, "app-auth-code")
	if err != nil || grant.AppID != "2026000099" {
		t.Fatal("authorisation failed", err)
	}
	// 在实时授权状态检查之后交换原生代码
	mini, err := p.ExchangeMiniCode(ctx, grant.AppID, grant.Token, "native-code")
	scoped := err == nil && mini.AppSubject.Value == "scoped-openid" && mini.AppSubject.Kind == "openid"
	if !scoped || mini.AppSubject.Namespace != grant.AppID {
		t.Fatal("delegated login failed", err)
	}
	if f.requests != 3 {
		t.Fatal("live authorisation status was not checked")
	}
	if _, err := p.ExchangeMiniCode(ctx, "2026000088", grant.Token, "native-code"); !errors.Is(err, apperrors.ErrPlatformRejected) || f.requests != 4 {
		t.Fatal("cross-app token accepted")
	}

	link, err := p.AuthorisationURL("https://api.example.com/platform/alipay/return", strings.Repeat("s", 43))
	u, _ := url.Parse(link)
	if err != nil || u.Host != "openauth.alipay.com" || u.Query().Get("app_id") != p.appID {
		t.Fatal("bad authorisation URL")
	}
}

// TestAlipayResponseSignatureFailures 验证未签名、被篡改和含义模糊的响应，并拒绝这些响应
func TestAlipayResponseSignatureFailures(t *testing.T) {
	p, key := alipayFixture(t)
	const method = "alipay.open.auth.token.app"
	const body = `{"auth_app_id":"2026000099","app_auth_token":"secret","app_refresh_token":"refresh"}`
	good := readResponse(t, alipayReply(t, key, method, body))
	open := strings.TrimSuffix(good, "}")
	cases := map[string]string{
		"unsigned":            data.StrConcat(`{"alipay_open_auth_token_app_response":`, body, `}`),
		"tampered":            strings.Replace(good, "secret", "attacker-token", 1),
		"reformatted":         strings.Replace(good, `"auth_app_id":`, `"auth_app_id" :`, 1),
		"duplicate signature": data.StrConcat(open, `,"sign":"bad"}`),
		"duplicate response":  data.StrConcat(open, `,"alipay_open_auth_token_app_response":`, body, `}`),
		"ambiguous error":     data.StrConcat(open, `,"error_response":{"code":"40001"}}`),
		"unsigned error":      `{"error_response":{"code":"40001","sub_msg":"secret echo"}}`,
		"signed failure":      readResponse(t, alipayReply(t, key, method, `{"code":"40004","sub_msg":"secret echo"}`)),
		"duplicate inner field": readResponse(t, alipayReply(t, key, method,
			data.StrConcat(strings.TrimSuffix(body, "}"), `,"auth_app_id":"other"}`))),
	}

	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			p.http.Transport = platformTransport(func(*http.Request) (*http.Response, error) { return platformReply(raw), nil })
			grant, err := p.ExchangeAuthorisationCode(context.Background(), "temporary-code")
			if err == nil || grant != nil || strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "temporary-code") {
				t.Fatal("invalid signed response accepted or secret leaked")
			}
		})
	}
}

// readResponse 读取并关闭测试数据响应体
func readResponse(t *testing.T, response *http.Response) string {
	t.Helper()
	defer response.Body.Close()
	raw, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// TestAlipayNotificationSignatures 验证通知签名、重复性和算法有效性
func TestAlipayNotificationSignatures(t *testing.T) {
	p, key := alipayFixture(t)
	values := map[string]string{"app_id": p.appID, "notify_id": "notification-1", "sign_type": "RSA2", "biz_content": `{"auth_app_id":"2026000099"}`}
	values["sign"] = alipaySigned(t, key, alipayCanonical(values, true))
	form := url.Values{}
	for k, v := range values {
		form.Set(k, v)
	}
	verified, err := p.VerifyNotification(form)
	if err != nil || verified["notify_id"] != "notification-1" || verified["sign"] != "" {
		t.Fatal("valid notification failed")
	}

	form.Set("app_id", "different-app")
	if _, err := p.VerifyNotification(form); err == nil {
		t.Fatal("tampered notification accepted")
	}
	form.Set("app_id", p.appID)
	form.Add("notify_id", "duplicate")
	if _, err := p.VerifyNotification(form); err == nil {
		t.Fatal("duplicate notification accepted")
	}

	form.Del("notify_id")
	form.Set("notify_id", "notification-1")
	form.Set("sign_type", "RSA")
	if _, err := p.VerifyNotification(form); err == nil {
		t.Fatal("algorithm downgrade accepted")
	}
}

// alipayConnectorKeys 将测试数据中的密钥按照支付宝连接器存储的格式进行编码
func alipayConnectorKeys(t *testing.T, p *AlipayPlatform) (private, public []byte) {
	t.Helper()
	rawPrivate, err := x509.MarshalPKCS8PrivateKey(p.privateKey)
	if err != nil {
		t.Fatal(err)
	}
	rawPublic, err := x509.MarshalPKIXPublicKey(p.publicKey)
	if err != nil {
		t.Fatal(err)
	}
	private = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rawPrivate})
	public = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: rawPublic})
	return private, public
}

// currentAlipay 加载当前的支付宝提供程序，在加载错误时测试失败
func currentAlipay(t *testing.T) *AlipayPlatform {
	t.Helper()
	current, err := CurrentPlatform(context.Background(), "alipay")
	if err != nil {
		t.Fatal(err)
	}
	if current.Wechat != nil {
		t.Fatal("another platform was loaded")
	}
	return current.Alipay
}

// TestPlatformConnectorRotationAndDisable 验证提供方的重复使用、凭据的轮换和移除
func TestPlatformConnectorRotationAndDisable(t *testing.T) {
	identityTestDatabase(t)
	p, _ := alipayFixture(t)
	private, public := alipayConnectorKeys(t, p)
	r := testutil.Connector(t, "alipay", map[string]any{"app_id": p.appID, "public_key": string(public)}, map[string]string{"private_key": string(private)})
	first := currentAlipay(t)
	if first == nil {
		t.Fatal("DB connector not used")
	}
	if currentAlipay(t) != first {
		t.Fatal("unchanged adapter not reused")
	}

	// 将存储的密钥替换为不可用的值
	if e := r.Seal(map[string]string{"private_key": "private-secret-must-not-echo"}); e != nil {
		t.Fatal(e)
	}
	if _, e := database.E.ID(r.ID).Cols("sealed_secrets").Update(&r); e != nil {
		t.Fatal(e)
	}
	current, err := CurrentPlatform(context.Background(), "alipay")
	if current != nil || !errors.Is(err, apperrors.ErrPlatformUnavailable) || strings.Contains(err.Error(), "must-not-echo") {
		t.Fatal("invalid credentials reused cached platform", err)
	}

	// 拒绝格式错误的密钥以及作为平台密钥呈现的应用密钥
	for name, privatePEM := range map[string][]byte{"invalid": []byte("private-secret-must-not-echo"), "extra PEM": append(bytes.Clone(private), private...)} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewAlipayPlatform(p.appID, privatePEM, public); err == nil {
				t.Fatal("malformed key accepted")
			}
		})
	}
	ownPublic, err := x509.MarshalPKIXPublicKey(&p.privateKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewAlipayPlatform(p.appID, private, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ownPublic})); err == nil {
		t.Fatal("ISV's own public key accepted as Alipay's key")
	}

	if _, err := database.E.ID(r.ID).Delete(new(connector.Record)); err != nil {
		t.Fatal(err)
	}
	if currentAlipay(t) != nil {
		t.Fatal("empty config should disable adapters")
	}
}

// TestCurrentPlatformDistinguishesFailuresFromAbsence 检查负载错误会保留其原因，并且与没有连接器的情况不同
func TestCurrentPlatformDistinguishesFailuresFromAbsence(t *testing.T) {
	identityTestDatabase(t)
	ctx := context.Background()
	absent, err := CurrentPlatform(ctx, "wechat")
	if err != nil || absent == nil || absent.Wechat != nil || absent.Alipay != nil {
		t.Fatal("an absent connector must load as not configured without an error", err)
	}
	if _, err := CurrentPlatform(ctx, "unknown"); !errors.Is(err, apperrors.ErrPlatformInput) {
		t.Fatal("unknown platform accepted", err)
	}

	// 存储无法解密的凭据
	component := wechatFixture(t)
	r := testutil.Connector(t, "wechat", map[string]any{"component_app_id": component.appID}, map[string]string{
		"component_secret": component.secret, "callback_token": component.callbackToken,
		"encoding_aes_key": base64.RawStdEncoding.EncodeToString(component.aesKey),
	})
	if loaded, err := CurrentPlatform(ctx, "wechat"); err != nil || loaded.Wechat == nil {
		t.Fatal("configured connector did not load", err)
	}

	if _, err := database.E.Exec("UPDATE connectors SET sealed_secrets='unreadable-credentials' WHERE id=?", r.ID); err != nil {
		t.Fatal(err)
	}
	loaded, err := CurrentPlatform(ctx, "wechat")
	if loaded != nil || !errors.Is(err, apperrors.ErrConnectorCredentialsUnavailable) || !errors.Is(err, apperrors.ErrPlatformUnavailable) {
		t.Fatal("unreadable credentials were not reported with their cause", err)
	}
	if errors.Is(err, apperrors.ErrConnectorNotConfigured) || errors.Is(err, apperrors.ErrConnectorsUnavailable) {
		t.Fatal("credential failure is indistinguishable from other outcomes", err)
	}
	if alipay, err := CurrentPlatform(ctx, "alipay"); err != nil || alipay.Alipay != nil {
		t.Fatal("a broken platform affected another platform", err)
	}

	// 破坏连接器表会导致数据库故障
	if _, err := database.E.Exec("ALTER TABLE connectors RENAME TO connectors_unavailable"); err != nil {
		t.Fatal(err)
	}
	loaded, err = CurrentPlatform(ctx, "wechat")
	var cause *pq.Error
	if loaded != nil || !errors.Is(err, apperrors.ErrConnectorsUnavailable) || !errors.As(err, &cause) || cause.Code != "42P01" {
		t.Fatal("database failure was not reported with its cause", err)
	}
	if errors.Is(err, apperrors.ErrConnectorNotConfigured) || errors.Is(err, apperrors.ErrConnectorCredentialsUnavailable) {
		t.Fatal("database failure is indistinguishable from other outcomes", err)
	}
	if status, _, known := httpfault.Classify(err); !known || status != http.StatusServiceUnavailable {
		t.Fatal("load failure must map to service unavailability", status)
	}
}

// failingPlatformTransports 构建不会暴露 secrets 的传输层
func failingPlatformTransports(t *testing.T) map[string]platformTransport {
	const duplicate = `{"component_access_token":"one","component_access_token":"two","expires_in":7200}`
	const rejected = `{"errcode":40001,"errmsg":"do-not-echo","component_access_token":"bad","expires_in":7200}`
	oversized := strings.Repeat("x", platformResponseLimit+1)
	return map[string]platformTransport{
		"network error":  func(*http.Request) (*http.Response, error) { return nil, errors.New("url?secret=do-not-echo") },
		"oversized":      func(*http.Request) (*http.Response, error) { return platformReply(oversized), nil },
		"duplicate JSON": func(*http.Request) (*http.Response, error) { return platformReply(duplicate), nil },
		"platform error": func(*http.Request) (*http.Response, error) { return platformReply(rejected), nil },
		"redirect": func(r *http.Request) (*http.Response, error) {
			if r.URL.Host != "api.weixin.qq.com" {
				t.Fatal("followed credential redirect")
			}
			header := http.Header{"Location": {"https://attacker.test/"}}
			return &http.Response{StatusCode: 302, Header: header, Body: io.NopCloser(strings.NewReader(""))}, nil
		},
	}
}

// TestPlatformTransportLimitsAndRedaction 检查受限制的平台故障不会暴露任何请求或响应的机密信息
func TestPlatformTransportLimitsAndRedaction(t *testing.T) {
	c := wechatFixture(t)
	for name, transport := range failingPlatformTransports(t) {
		t.Run(name, func(t *testing.T) {
			c.http.Transport = transport
			result, err := c.ComponentToken(context.Background(), "private-ticket")
			if result != nil || err == nil || strings.Contains(err.Error(), "do-not-echo") || strings.Contains(err.Error(), "private-ticket") {
				t.Fatal("unsafe failure handling")
			}
		})
	}

	for _, callback := range []string{
		"http://api.example.com/return", "https://user:password@api.example.com/return",
		"https://api.example.com/return#fragment", "https://api.example.com/return?state=existing",
	} {
		if _, err := platformCallback(callback, strings.Repeat("s", 43)); err == nil {
			t.Fatal("invalid callback accepted")
		}
	}
}

// TestPlatformHTTPCauses 检查传输和响应失败，以便保留安全诊断信息及类型化的原因
func TestPlatformHTTPCauses(t *testing.T) {
	const endpoint = "https://platform.example.test/exchange?secret=private-ticket"
	timeout := &net.OpError{Op: "read", Net: "tcp", Err: context.DeadlineExceeded}
	client := &http.Client{Transport: platformTransport(func(*http.Request) (*http.Response, error) {
		return nil, timeout
	})}
	_, err := platformRequest(t.Context(), client, http.MethodGet, endpoint, "", nil)
	var network *net.OpError
	var address *url.Error
	if !errors.Is(err, apperrors.ErrPlatformUnavailable) || !errors.Is(err, context.DeadlineExceeded) ||
		!errors.As(err, &network) || network != timeout || !errors.As(err, &address) || address.URL != "" {
		t.Fatal("send failure lost its classification, sanitised address or underlying timeout")
	}
	diagnostic := apperrors.Describe(err)
	raw, marshalErr := json.Marshal(diagnostic)
	if marshalErr != nil || !slices.Contains(diagnostic.Operations, "platform.http.send") ||
		bytes.Contains(raw, []byte("private-ticket")) || strings.Contains(err.Error(), "private-ticket") {
		t.Fatal("send failure lost its operation or exposed the request address")
	}

	// 通过相同的平台边界读取截断的响应
	client.Transport = platformTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(iotest.ErrReader(io.ErrUnexpectedEOF))}, nil
	})
	_, err = platformRequest(t.Context(), client, http.MethodGet, endpoint, "", nil)
	if !errors.Is(err, apperrors.ErrPlatformUnavailable) || !errors.Is(err, io.ErrUnexpectedEOF) ||
		!slices.Contains(apperrors.Describe(err).Operations, "platform.http.read") {
		t.Fatal("response failure lost its classification, operation or read cause", err)
	}
}

// FuzzWechatXML 验证微信文档解析，支持多种输入方式
func FuzzWechatXML(f *testing.F) {
	f.Add([]byte("<xml><InfoType>unauthorized</InfoType></xml>"))
	f.Add([]byte("<!DOCTYPE xml><xml/>"))
	f.Fuzz(func(t *testing.T, raw []byte) { _, _ = wechatXML(raw) })
}

// TestDirectAlipaySignatureBoundary 检查直接模式会保留委托响应的签名边界
func TestDirectAlipaySignatureBoundary(t *testing.T) {
	p, platformKey := alipayFixture(t)
	validSignature := false
	p.http.Transport = platformTransport(func(r *http.Request) (*http.Response, error) {
		values := alipayRequestValues(t, p, r)
		native := values["method"] == "alipay.system.oauth.token" && values["code"] == "native-code" && values["grant_type"] == "authorization_code"
		if !native || values["app_auth_token"] != "" || values["biz_content"] != "" {
			t.Fatal("direct request must bind the app and sign top-level parameters")
		}
		body := `{"open_id":"direct-openid","user_id":"2088legacy","union_id":"never-auto-merge","access_token":"never-return"}`
		if !validSignature {
			return platformReply(data.StrConcat(`{"alipay_system_oauth_token_response":`, body, `,"sign":"invalid"}`)), nil
		}
		return alipayReply(t, platformKey, values["method"], body), nil
	})
	if _, err := p.ExchangeDirectMiniCode(context.Background(), "native-code"); !errors.Is(err, apperrors.ErrPlatformSignature) {
		t.Fatal("unsigned or invalidly signed identity accepted", err)
	}

	validSignature = true
	identity, err := p.ExchangeDirectMiniCode(context.Background(), "native-code")
	scoped := err == nil && identity.AppSubject.Value == "direct-openid" && identity.AppSubject.Namespace == p.appID
	if !scoped || identity.AppSubject.Kind != "openid" {
		t.Fatal("verified identity lost AppID scope", err)
	}
	encoded, _ := json.Marshal(identity)
	if strings.Contains(string(encoded), "never-") {
		t.Fatal("credential or cross-app identifier leaked")
	}
}

// TestStoredCustomerGrant 验证旧版嵌套字段仍可恢复微信授权和应用绑定
func TestStoredCustomerGrant(t *testing.T) {
	if err := security.Init(base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901")), 2); err != nil {
		t.Fatal(err)
	}
	const stored = `{
		"purpose":"customer-grant/v1","connection_id":"connection","platform":"wechat","component_id":"component","client_id":"client",
		"grant":{"app_id":"wx0123456789abcdef","wechat":{
			"AppID":"wx0123456789abcdef","AccessToken":"access","RefreshToken":"refresh","ExpiresAt":"2026-12-01T00:00:00Z"
		}}
	}`
	c := &Connection{
		ID: "connection", Platform: "wechat", ComponentAppID: "component", ClientID: "client", AppID: "wx0123456789abcdef",
		SealedCredentials: testutil.Must(security.Seal(stored)),
	}
	grant, err := OpenConnectionGrant(c)
	if err != nil || grant.Wechat.AccessToken != "access" || grant.Wechat.RefreshToken != "refresh" {
		t.Fatal("the stored grant lost its credentials", err)
	}
}

// directWechatFixture 使用密封的测试数据凭据创建一个拥有的微信连接
func directWechatFixture(t *testing.T) *Connection {
	t.Helper()
	if err := security.Init(base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901")), 2); err != nil {
		t.Fatal(err)
	}
	c := &Connection{ID: "direct-connection", Platform: "wechat", AppID: "wx0123456789abcdef", AccessMode: "direct"}
	sealed, err := SealDirect(c, DirectCredentials{AppSecret: strings.Repeat("a", 32)})
	if err != nil {
		t.Fatal(err)
	}
	c.SealedCredentials = sealed
	return c
}

// wechatOrigin 在测试期间，本地服务器上的微信交流平台
func wechatOrigin(t *testing.T, origin string) {
	t.Helper()
	previous := wechatAPIOrigin
	wechatAPIOrigin = origin
	t.Cleanup(func() { wechatAPIOrigin = previous })
}

// TestDirectWechatExchangeReusesPooledConnections 验证拥有相同传输层的交换及其连接
func TestDirectWechatExchangeReusesPooledConnections(t *testing.T) {
	c := directWechatFixture(t)
	var connections atomic.Int32
	sessionKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 16))
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.URL.Path != "/sns/jscode2session" || q.Get("appid") != c.AppID || q.Get("secret") != strings.Repeat("a", 32) || q.Get("js_code") != "native-code" {
			t.Error("direct exchange lost its application binding")
		}
		_, _ = io.WriteString(w, data.StrConcat(`{"openid":"direct-openid","session_key":"`, sessionKey, `"}`))
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	server.Start()
	t.Cleanup(server.Close)
	wechatOrigin(t, server.URL)

	// 在共享池上依次交换多个代码
	for range 5 {
		identity, err := ExchangeDirectCode(context.Background(), c, "native-code")
		if err != nil || identity.AppSubject.Value != "direct-openid" || identity.AppSubject.Namespace != c.AppID {
			t.Fatal("direct exchange failed", err)
		}
	}
	if connections.Load() != 1 {
		t.Fatalf("sequential direct exchanges opened %d connections", connections.Load())
	}
	component := wechatFixture(t)
	alipay, _ := alipayFixture(t)
	if directPlatformClient.Transport != platformPool || component.http.Transport != platformPool || alipay.http.Transport != platformPool {
		t.Fatal("platform clients do not share one connection pool")
	}
}

// TestDirectWechatExchangeRejectsAmbiguousResponses 验证拥有交换的交易所是否使用严格的微信信封
func TestDirectWechatExchangeRejectsAmbiguousResponses(t *testing.T) {
	c := directWechatFixture(t)
	sessionKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 16))
	reply := ""
	previous := directPlatformClient.Transport
	directPlatformClient.Transport = platformTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme != "https" || r.URL.Host != "api.weixin.qq.com" || r.Method != http.MethodGet {
			t.Fatal("direct exchange left the official endpoint")
		}
		return platformReply(reply), nil
	})
	t.Cleanup(func() { directPlatformClient.Transport = previous })

	for name, body := range map[string]string{
		"duplicate subject": data.StrConcat(`{"openid":"first","openid":"second","session_key":"`, sessionKey, `"}`),
		"platform error":    data.StrConcat(`{"errcode":40029,"errmsg":"invalid code","openid":"direct-openid","session_key":"`, sessionKey, `"}`),
		// cspell:disable-next-line
		"short session key": `{"openid":"direct-openid","session_key":"c2hvcnQ="}`,
		"missing subject":   data.StrConcat(`{"session_key":"`, sessionKey, `"}`),
		"trailing value":    data.StrConcat(`{"openid":"direct-openid","session_key":"`, sessionKey, `"} {}`),
	} {
		t.Run(name, func(t *testing.T) {
			reply = body
			if identity, err := ExchangeDirectCode(context.Background(), c, "native-code"); identity != nil || !errors.Is(err, apperrors.ErrPlatformRejected) {
				t.Fatal("ambiguous direct response accepted", err)
			}
		})
	}
	reply = data.StrConcat(`{"openid":"direct-openid","session_key":"`, sessionKey, `"}`)
	if identity, err := ExchangeDirectCode(context.Background(), c, "native-code"); err != nil || identity.AppSubject.Value != "direct-openid" {
		t.Fatal("valid direct response rejected", err)
	}
}

// cspell:ignore fasteregister

// TestWechatEventKindsRequireTheirFields 检查一种已处理的类型，当其字段被拒绝时，另一种类型则被保留
func TestWechatEventKindsRequireTheirFields(t *testing.T) {
	c := wechatFixture(t)
	now := time.Now().UTC().Truncate(time.Second)

	for _, kind := range []string{"component_verify_ticket", "authorized", "updateauthorized", "unauthorized"} {
		query, raw := encryptedWechat(t, c, testutil.WechatEventXML(c.appID, now, kind, ""), c.appID, now)

		if event, err := c.VerifyEvent(query, raw, now); event != nil || !errors.Is(err, apperrors.ErrPlatformSignature) {
			t.Fatal("handled event accepted without its field", kind, err)
		}
	}

	query, raw := encryptedWechat(t, c, testutil.WechatEventXML(c.appID, now, "notify_third_fasteregister", ""), c.appID, now)
	event, err := c.VerifyEvent(query, raw, now)

	if err != nil || event.Kind != "notify_third_fasteregister" || event.AppID != "" || event.VerifyTicket != "" || event.ID == "" {
		t.Fatal("unhandled verified event not kept", err)
	}
}
