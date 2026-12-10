// Package oidc 实现 OpenID Connect 及相关应用登录流程
package oidc

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"sync/atomic"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/logger"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/protocol/oidcscope"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/service/dynamic"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/rs/cors"
	"github.com/zitadel/oidc/v3/pkg/op"
	"go.gh.ink/toolbox/data"
	"golang.org/x/text/language"
)

type signingKey struct {
	key *rsa.PrivateKey
	id  string
}

// SignatureAlgorithm 返回签名密钥算法
func (k *signingKey) SignatureAlgorithm() jose.SignatureAlgorithm { return jose.RS256 }

// Key 返回底层的加密密钥
func (k *signingKey) Key() any { return k.key }

// ID 返回加密密钥标识符
func (k *signingKey) ID() string { return k.id }

type publicKey struct {
	key *rsa.PublicKey
	id  string
}

// Algorithm 返回验证密钥算法
func (k *publicKey) Algorithm() jose.SignatureAlgorithm { return jose.RS256 }

// Key 返回底层的加密密钥
func (k *publicKey) Key() any { return k.key }

// ID 返回加密密钥标识符
func (k *publicKey) ID() string { return k.id }

// Use 返回用于签名的公钥
func (k *publicKey) Use() string { return "sig" }

// Storage 提供 OIDC 持久化、签名密钥和动态客户端快照
type Storage struct {
	keys     atomic.Pointer[keyState]
	metadata *dynamic.Registry
}

// S 持有共享的 OIDC 存储实现
var S *Storage

// Provider 持有配置的 OIDC 协议提供方
var Provider *op.Provider

type browserContext struct {
	Session *model.Session
	User    *model.User
	Binding string
}

// clientAuthentication 保留已验证的客户端标识符以供请求使用
type clientAuthentication struct {
	ID, Hash string
	expires  time.Time
}

// Init 创建带有存储、签名密钥和策略的 OIDC 提供方
func Init() error {
	c := config.Get()
	raw, e := security.DecodeEncryptionKey(c.Security.EncryptionKey)
	if e != nil {
		return apperrors.WithContext(e, "oidc.encryption_key")
	}
	cryptoKey := sha256.Sum256(append([]byte("Cerunite OIDC v1:"), raw...))

	// 先加载签名材料，再用部署配置建立协议提供方
	state, e := loadSigningKeys()
	if e != nil {
		return e
	}
	storage := &Storage{metadata: dynamic.NewRegistry()}
	storage.keys.Store(state)

	opts := []op.Option{op.WithCORSOptions(&cors.Options{
		AllowedOrigins: []string{"*"}, AllowedMethods: []string{"GET", "POST", "OPTIONS"},
		AllowedHeaders: []string{"Authorization", "Content-Type"}, AllowCredentials: false,
	}), op.WithHttpInterceptors(exchangeStandardTokens)}
	if c.Development {
		opts = append(opts, op.WithAllowInsecure())
	}
	provider, e := op.NewProvider(&op.Config{
		BackChannelLogoutSupported: true, BackChannelLogoutSessionSupported: true, CryptoKey: cryptoKey,
		CodeMethodS256: true, GrantTypeRefreshToken: true, DefaultLogoutRedirectURI: data.StrConcat(c.URLs.Account, "/login"),
		SupportedUILocales: []language.Tag{language.MustParse("zh-CN"), language.English},
		SupportedScopes:    oidcscope.Supported(true),
	}, &protocolStorage{storage: storage}, op.StaticIssuer(c.URLs.API), opts...)
	if e != nil {
		return e
	}
	S, Provider = storage, provider
	configureProtocolLogging()
	return nil
}

// Handler 返回 OIDC 协议 HTTP 处理程序
func Handler() http.Handler { return http.HandlerFunc(serveProtocol) }

// serveProtocol 绑定浏览器上下文，审计结果并发送协议请求
func serveProtocol(w http.ResponseWriter, r *http.Request) {
	if !auditProtocolEndpoint(r.URL.Path) && r.URL.Path != "/keys" && r.URL.Path != "/.well-known/openid-configuration" {
		http.NotFound(w, r)
		return
	}

	if r.URL.Path == "/authorize/callback" && r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		rejectProtocol(w, apperrors.ErrOAuthMethodNotAllowed)
		return
	}

	// 把浏览器会话与本次协议请求绑定，以便后续记录对应的操作结果
	r, state, browserErr := protocolBrowser(r)
	capture := &protocolResponse{
		ResponseWriter: w, status: http.StatusOK, logout: state.logout,
		inspectForm: r.URL.Path == "/authorize" || r.URL.Path == "/authorize/callback",
	}
	if slices.Contains([]string{"/oauth/token", "/userinfo", "/oauth/introspect", "/revoke"}, r.URL.Path) {
		capture.providerFailure = state.failure
		capture.userinfo = r.URL.Path == "/userinfo"
	}
	defer func() {
		logger.RetainFailure(r.Context(), state.failure.failure)
		logger.RetainFailure(r.Context(), capture.failure)
	}()
	dispatchProtocol(capture, r, state.browser, browserErr)
	S.auditProtocol(r, capture)
}

// dispatchProtocol 在准备完成后，对请求进行路由处理，但在完成之前不记录结果
func dispatchProtocol(capture *protocolResponse, r *http.Request, b browserContext, browserErr error) {
	if browserErr != nil {
		contextualProtocolFailure(r.Context(), browserErr, "session.read")
		rejectProtocol(capture, apperrors.ErrServiceUnavailable)
		return
	}
	if routeProtocolGrant(capture, r) {
		return
	}
	authorisationProtocol(capture, r, b)
}

// protocolBrowser 将账号会话和注销响应状态附加到协议请求
func protocolBrowser(r *http.Request) (*http.Request, protocolRequestState, error) {
	ctx := r.Context()
	state := protocolState(ctx)
	state.ownsLogging = true
	state.tokenEndpoint = r.URL.Path == "/oauth/token"
	state.client = &clientAuthentication{}
	state.lifetime = &grantLifetime{}
	state.failure = &protocolFailureState{}

	// 为此次签发方请求加载浏览器权限
	var sessionErr error
	if cookie, err := r.Cookie(auth.CookieName("account")); err == nil {
		session, user, err := optionalBrowserSession(ctx, cookie.Value)
		sessionErr = err
		if session != nil {
			state.browser.Session = session
			state.browser.User = user
		}
	}
	if r.URL.Path == "/end_session" {
		state.logout = &logoutBrowserState{}
		if cookie, err := r.Cookie(auth.CookieName("admin")); err == nil {
			state.logout.adminHash = security.Digest(cookie.Value)
		}
	}
	return r.WithContext(withProtocolState(ctx, state)), state, sessionErr
}

// optionalBrowserSession 区分未通过身份验证和会话存储不可用的情况
func optionalBrowserSession(ctx context.Context, token string) (*model.Session, *model.User, error) {
	session, user, err := auth.SessionFromRequest(ctx, token, "account")
	if errors.Is(err, apperrors.ErrAuthenticationDenied) || errors.Is(err, apperrors.ErrRecordNotFound) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, apperrors.WithContext(apperrors.WithCause(apperrors.ErrSessionUnavailable, err), "session.read")
	}
	return session, user, nil
}

// routeProtocolGrant 处理特定类型的授权，并拒绝其他类型的无凭据凭证
func routeProtocolGrant(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path == "/end_session" {
		endBrowserSession(w, r)
		return true
	}

	if r.URL.Path == "/userinfo" {
		return rejectUserinfoRequest(w, r)
	}

	if r.URL.Path == "/device_authorization" {
		authoriseDevice(w, r)
		return true
	}

	if r.URL.Path == "/oauth/token" && r.Method == http.MethodPost {
		if err := parseProtocolForm(w, r); err != nil {
			rejectProtocol(w, err)
			return true
		}

		if !singleTokenParameters(r.PostForm) {
			rejectProtocol(w, apperrors.ErrOAuthInvalidRequest)
			return true
		}

		// 在令牌端点按授权类型分派，设备授权和模拟访问各有独立的兑换规则
		grant := r.Form.Get("grant_type")
		if (grant == deviceGrant || grant == impersonationGrant) && !tokenQueryAllowed(w, r) {
			return true
		}
		switch grant {
		case deviceGrant:
			deviceExchange(w, r)
			return true
		case impersonationGrant:
			impersonationExchange(w, r)
			return true
		}
	}
	return false
}

// rejectUserinfoRequest 与提供方共享解析后的凭据形式，并拒绝用于其他目的凭据
func rejectUserinfoRequest(w http.ResponseWriter, r *http.Request) bool {
	if err := parseProtocolForm(w, r); err != nil {
		rejectProtocol(w, err)
		return true
	}
	raw, err := op.ParseUserinfoRequest(r, Provider.Decoder())
	if err != nil {
		rejectProtocol(w, apperrors.ErrOAuthInvalidRequest)
		return true
	}
	if state := protocolState(r.Context()).failure; state != nil {
		state.bearerPresented = raw != ""
	}

	// 先核验此用途对应的令牌前缀、编码和长度
	if !security.ValidPurposeToken(raw, security.ManagementTokenPrefix) && !security.ValidPurposeToken(raw, security.PersonalTokenPrefix) {
		return false
	}
	w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	rejectProtocol(w, apperrors.ErrOIDCAccessTokenInvalid)
	return true
}

// parseProtocolForm 读取一个有限的签发方格式，并对解析失败进行分类
func parseProtocolForm(w http.ResponseWriter, r *http.Request) error {
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	if err := r.ParseForm(); err != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrOAuthInvalidRequest, err), "oidc.form.parse")
	}
	return nil
}

// authorisationProtocol 准备元数据，验证回调，并为 OIDC 提供方提供服务
func authorisationProtocol(capture *protocolResponse, r *http.Request, b browserContext) {
	w := capture
	formLocale := i18n.Locale(r.Context(), "zh-CN")
	parameters, ok := authorisationParameters(w, r)
	if !ok {
		return
	}

	// 在选择响应目的地之前，先解析动态元数据
	var metadataCallback *url.URL
	var metadataOK bool
	r, metadataCallback, metadataOK = prepareMetadata(w, r, parameters)
	if !metadataOK || !validateRequestedCallback(w, r, parameters) {
		return
	}
	if r.URL.Path == "/oauth/token" && !tokenQueryAllowed(w, r) {
		return
	}

	if preferred := i18n.PreferredLocales(parameters.Get("ui_locales")); preferred != "" {
		formLocale = preferred
	}
	if r.URL.Path == "/authorize/callback" {
		authorisationCallback(w, r, b, formLocale)
		return
	}

	if r.URL.Path == "/authorize" {
		state := protocolState(r.Context())
		state.requestURI = parameters.Has("request_uri")
		r = r.WithContext(withProtocolState(r.Context(), state))
		configureAuthorisationResponse(w, r, parameters, metadataCallback, formLocale)
	}
	Provider.ServeHTTP(w, r)
}

// configureAuthorisationResponse 校验回调目标并为授权响应设置发行方标识或表单回传方式
func configureAuthorisationResponse(w *protocolResponse, r *http.Request, parameters url.Values, metadataCallback *url.URL, locale string) {
	w.issuerCallback = metadataCallback
	id := parameters.Get("client_id")
	issuer := AuthorisationResponseIssuer(id)
	form := parameters.Get("response_mode") == "form_post"
	if !form && (metadataCallback != nil || issuer == "") {
		return
	}

	uri := parameters.Get("redirect_uri")
	client, err := S.GetClientByClientID(r.Context(), id)

	// 只有当前仍登记的回调地址才能接收带发行方标识的响应或表单回传
	if err != nil || !registeredRedirect(client.(*Client), uri) {
		return
	}
	callback, err := url.Parse(uri)
	if err != nil {
		return
	}
	protocolState(r.Context()).client.ID = client.GetID()
	if issuer != "" {
		w.issuerCallback = callback
	}
	if form {
		w.formPost = &protocolFormPost{callback: callback, locale: locale, issuer: issuer}
	}
}

// SigningKey 返回活跃的 OIDC 签名密钥
func (s *Storage) SigningKey(context.Context) (op.SigningKey, error) {
	state := s.keys.Load()
	if state == nil {
		return nil, apperrors.ErrSigningKeyUnavailable
	}
	return &state.signer, nil
}

// SignatureAlgorithms 返回支持的令牌签名算法
func (s *Storage) SignatureAlgorithms(context.Context) ([]jose.SignatureAlgorithm, error) {
	return []jose.SignatureAlgorithm{jose.RS256}, nil
}

// KeySet 返回公共验证密钥集
func (s *Storage) KeySet(context.Context) ([]op.Key, error) {
	state := s.keys.Load()
	if state == nil {
		return nil, apperrors.ErrSigningKeyUnavailable
	}
	return append([]op.Key(nil), state.public...), nil
}
