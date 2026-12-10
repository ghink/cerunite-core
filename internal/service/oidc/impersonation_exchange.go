package oidc

import (
	stdjson "encoding/json"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// impersonationCredentials 包含为交换提供的解码后的客户端身份验证信息
type impersonationCredentials struct {
	id     string
	secret string
	basic  bool
}

// impersonationExchange 验证并交换由管理员颁发的冒充票据
func impersonationExchange(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Content-Type", "application/json")
	ip := clientAddress(r)
	if allowed, err := cache.Allow(r.Context(), "impersonation-exchange", ip, 60, time.Minute); err != nil {
		retainProtocolFailure(w, err, "oidc.impersonation.limit")
		rejectProtocol(w, err)
		return
	} else if !allowed {
		rejectProtocol(w, apperrors.ErrOAuthTemporarilyUnavailable)
		return
	}

	// 在解码客户端身份验证之前，先验证解析后的格式是否正确
	if !validImpersonationForm(r) {
		rejectProtocol(w, apperrors.ErrOAuthInvalidRequest)
		return
	}
	credentials, ok := readImpersonationCredentials(w, r)
	if !ok {
		return
	}
	form := r.PostForm
	response, err := redeemImpersonation(r.Context(), credentials.id, credentials.secret, credentials.basic,
		form.Get("subject_token"), form.Get("code_verifier"), ip)
	if err != nil {
		impersonationExchangeFailure(w, err)
		return
	}
	_ = stdjson.NewEncoder(w).Encode(response)
}

// validImpersonationForm 检查方法、内容类型以及单例交换参数
func validImpersonationForm(r *http.Request) bool {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != http.MethodPost || err != nil || media != "application/x-www-form-urlencoded" || r.URL.RawQuery != "" {
		return false
	}
	allowed := []string{"grant_type", "client_id", "subject_token", "subject_token_type", "requested_token_type", "code_verifier"}
	for key, values := range r.PostForm {
		if !slices.Contains(allowed, key) || len(values) != 1 {
			return false
		}
	}
	form := r.PostForm
	return form.Get("subject_token_type") == impersonationSubjectType &&
		(form.Get("requested_token_type") == "" || form.Get("requested_token_type") == accessTokenType) &&
		validEncodedProof(form.Get("subject_token"))
}

// readImpersonationCredentials 解码一种客户端身份验证方法，并记录格式错误的请求失败情况
func readImpersonationCredentials(w http.ResponseWriter, r *http.Request) (impersonationCredentials, bool) {
	id, secret, basic := r.BasicAuth()
	if r.Header.Get("Authorization") != "" && !basic {
		rejectProtocol(w, apperrors.ErrOAuthInvalidClient)
		return impersonationCredentials{}, false
	}

	// 客户端凭据可以来自 HTTP Basic 或表单，混用两种方式时拒绝请求
	if basic {
		var err error
		id, err = url.QueryUnescape(id)
		if err != nil {
			rejectProtocol(w, apperrors.ErrOAuthInvalidClient)
			return impersonationCredentials{}, false
		}
		secret, err = url.QueryUnescape(secret)
		if err != nil || r.PostForm.Has("client_id") {
			rejectProtocol(w, apperrors.ErrOAuthInvalidRequest)
			return impersonationCredentials{}, false
		}
	} else {
		id = r.PostForm.Get("client_id")
	}

	if id == "" {
		rejectProtocol(w, apperrors.ErrOAuthInvalidClient)
		return impersonationCredentials{}, false
	}
	return impersonationCredentials{id: id, secret: secret, basic: basic}, true
}

// impersonationExchangeFailure 将兑换失败情况映射到令牌交换响应中
func impersonationExchangeFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, apperrors.ErrImpersonationClient):
		w.Header().Set("WWW-Authenticate", `Basic realm="oauth"`)
		rejectProtocol(w, err)
	case apperrors.ClientFailure(err):
		rejectProtocol(w, apperrors.WithCause(apperrors.ErrOAuthInvalidGrant, err))
	default:
		retainProtocolFailure(w, err, "oidc.impersonation.exchange")
		rejectProtocol(w, err)
	}
}
