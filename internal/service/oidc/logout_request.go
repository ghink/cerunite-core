package oidc

// 保留上游 OIDC 声明字段的拼写
// cspell:ignoreRegExp /claims\.AuthorizedParty/g

import (
	"net/http"
	"slices"
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

// endBrowserSession 在授权注销后返回已注册的应用，或者在没有问题的无操作情况下返回
func endBrowserSession(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		rejectProtocol(w, apperrors.ErrOAuthMethodNotAllowed)
		return
	}

	// 限制并解析退出请求，再让会话服务选取允许的返回地址
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	ctx := op.ContextWithIssuer(r.Context(), config.Get().URLs.API)
	r = r.WithContext(ctx)
	request, err := parseLogoutRequest(r)
	if err != nil {
		op.RequestError(w, r, contextualProtocolFailure(ctx, err, "oidc.logout.request"), nil)
		return
	}

	redirect, err := S.TerminateSessionFromRequest(ctx, request)
	if err != nil {
		op.RequestError(w, r, contextualProtocolFailure(ctx, err, "oidc.logout.terminate"), nil)
		return
	}
	http.Redirect(w, r, redirect, http.StatusFound)
}

// parseLogoutRequest 验证单例参数以及当前已注册的返回地址
func parseLogoutRequest(r *http.Request) (*op.EndSessionRequest, error) {
	request, err := op.ParseEndSessionRequest(r, Provider.Decoder())
	if err != nil {
		return nil, protocol.ErrInvalidRequest().WithParent(err)
	}
	for _, values := range r.Form {
		if len(values) != 1 {
			return nil, protocol.ErrInvalidRequest()
		}
	}
	if err := selectLogoutHint(request); err != nil {
		return nil, err
	}
	if request.ClientID == "" && request.IdTokenHint == "" {
		return nil, protocol.ErrInvalidRequest()
	}
	return op.ValidateEndSessionRequest(r.Context(), request, Provider)
}

// selectLogoutHint 提示所用的签名密钥不可用时，仅据此定位应用，禁止用该提示批准注销
func selectLogoutHint(request *protocol.EndSessionRequest) error {
	if request.IdTokenHint == "" {
		return nil
	}
	if len(request.IdTokenHint) > 32*1024 || strings.Count(request.IdTokenHint, ".") != 2 {
		return protocol.ErrInvalidRequest()
	}
	token, err := jwt.ParseSigned(request.IdTokenHint, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil || len(token.Headers) != 1 || token.Headers[0].KeyID == "" {
		return protocol.ErrInvalidRequest().WithParent(err)
	}
	var claims protocol.IDTokenClaims
	if err := token.UnsafeClaimsWithoutVerification(&claims); err != nil {
		return protocol.ErrInvalidRequest().WithParent(err)
	}
	if claims.Issuer != config.Get().URLs.API || claims.AuthorizedParty == "" ||
		!slices.Contains(claims.Audience, claims.AuthorizedParty) ||
		request.ClientID != "" && request.ClientID != claims.AuthorizedParty {
		return protocol.ErrInvalidRequest()
	}

	// 只有当前可验证的提示才能到达浏览器撤销路径
	for _, key := range S.keys.Load().public {
		if key.ID() == token.Headers[0].KeyID {
			return nil
		}
	}
	request.ClientID = claims.AuthorizedParty
	request.IdTokenHint = ""
	return nil
}
