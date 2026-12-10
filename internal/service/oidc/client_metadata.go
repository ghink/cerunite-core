package oidc

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/protocol/redirect"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/protocol/cimd"
	"git.ghink.net/ghink/cerunite-core/internal/service/dynamic"

	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"xorm.io/builder"
)

// metadataSnapshot 从上下文中返回验证后的动态应用快照
func metadataSnapshot(ctx context.Context) *dynamic.Snapshot {
	return protocolState(ctx).metadata
}

// registeredRedirect 检查当前应用的回调和原生回环端口规则
func registeredRedirect(client *Client, uri string) bool {
	if client.Model.Dynamic {
		return cimd.MatchesRedirect(client.Model.Redirects, uri)
	}
	return redirect.Matches(client.Model.Redirects, uri, client.Model.ApplicationType == "native")
}

// prepareMetadata 为协议条目请求准备经过验证的客户端元数据
func prepareMetadata(w http.ResponseWriter, r *http.Request, parameters url.Values) (*http.Request, *url.URL, bool) {
	id := parameters.Get("client_id")
	if r.URL.Path == "/oauth/token" {
		var err error
		id, err = tokenClientID(r)
		if err != nil {
			rejectProtocol(w, apperrors.ErrOAuthInvalidClient)
			return r, nil, false
		}
	}

	if !strings.HasPrefix(strings.ToLower(id), "https://") || r.URL.Path != "/authorize" && r.URL.Path != "/oauth/token" {
		return r, nil, true
	}

	// 在提供方处理请求之前暴露生成的令牌响应
	if r.URL.Path == "/oauth/token" && r.Header.Get("Origin") != "" {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Expose-Headers", "Retry-After")
	}
	isDynamic, err := dynamicClientFlag(r.Context(), id)
	if err == nil && !isDynamic {
		return r, nil, true
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		retainProtocolFailure(w, err, "oidc.metadata.lookup")
		rejectProtocol(w, apperrors.ErrOAuthServiceUnavailable)
		return r, nil, false
	}

	// 在获取动态请求的元数据之前，先验证该请求
	if !validateMetadataRequest(w, r, id, !errors.Is(err, sql.ErrNoRows), parameters) {
		return r, nil, false
	}
	snapshot, ok := resolveMetadataSnapshot(w, r, id)
	if !ok {
		return r, nil, false
	}
	if r.URL.Path == "/authorize" && !cimd.MatchesRedirect(snapshot.Metadata.Redirects, parameters.Get("redirect_uri")) {
		rejectProtocol(w, apperrors.ErrOAuthInvalidRequest)
		return r, nil, false
	}

	state := protocolState(r.Context())
	state.metadata = snapshot
	r = r.WithContext(withProtocolState(r.Context(), state))
	if r.URL.Path == "/authorize" {
		callback, _ := url.Parse(parameters.Get("redirect_uri"))
		return r, callback, true
	}
	return r, nil, true
}

// validateMetadataRequest 验证实例可用性、配额和动态请求参数
func validateMetadataRequest(w http.ResponseWriter, r *http.Request, id string, registered bool, parameters url.Values) bool {
	if id == config.Get().URLs.API || S.metadata == nil {
		rejectProtocol(w, apperrors.ErrOAuthClientRejected)
		return false
	}
	if allowed, err := cache.Allow(r.Context(), "cimd-protocol-ip", clientAddress(r), 30, time.Minute); err != nil {
		retainProtocolFailure(w, err, "oidc.metadata.limit")
		rejectProtocol(w, apperrors.ErrOAuthServiceUnavailable)
		return false
	} else if !allowed {
		rejectProtocol(w, apperrors.WithRetryAfter(apperrors.ErrRequestRateLimited, time.Minute))
		return false
	}
	if r.URL.Path == "/oauth/token" {
		if !validateMetadataToken(w, r, registered) {
			return false
		}
	} else if !validateMetadataAuthorisation(w, r, parameters) {
		return false
	}
	return true
}

// resolveMetadataSnapshot 解决动态元数据问题，并将查找失败的情况映射到协议响应中
func resolveMetadataSnapshot(w http.ResponseWriter, r *http.Request, id string) (*dynamic.Snapshot, bool) {
	snapshot, err := S.metadata.Resolve(r.Context(), id)
	if err != nil {
		if errors.Is(err, apperrors.ErrDynamicClientUnavailable) || errors.Is(err, apperrors.ErrClientMetadataInvalid) ||
			errors.Is(err, apperrors.ErrClientMetadataAddress) || errors.Is(err, apperrors.ErrClientMetadataIdentity) {
			rejectProtocol(w, apperrors.ErrOAuthClientRejected)
		} else {
			retainProtocolFailure(w, err, "oidc.metadata.resolve")
			rejectProtocol(w, apperrors.ErrOAuthServiceUnavailable)
		}
		return nil, false
	}
	return snapshot, true
}

// validateMetadataToken 验证动态应用令牌请求的凭据和授权形式
func validateMetadataToken(w http.ResponseWriter, r *http.Request, registered bool) bool {
	if !registered || len(r.PostForm["client_id"]) != 1 || len(r.URL.Query()) != 0 || r.Header.Get("Authorization") != "" {
		rejectProtocol(w, apperrors.ErrOAuthInvalidClient)
		return false
	}
	for _, name := range []string{"client_secret", "client_assertion", "client_assertion_type"} {
		if _, present := r.PostForm[name]; present {
			rejectProtocol(w, apperrors.ErrOAuthInvalidClient)
			return false
		}
	}
	if len(r.PostForm["grant_type"]) != 1 || !slices.Contains([]string{"authorization_code", "refresh_token"}, r.PostForm.Get("grant_type")) {
		rejectProtocol(w, apperrors.ErrOAuthUnauthorisedClient)
		return false
	}
	return true
}

// validateMetadataAuthorisation 检查明确的、支持的动态授权参数
func validateMetadataAuthorisation(w http.ResponseWriter, r *http.Request, parameters url.Values) bool {
	if _, err := url.ParseQuery(r.URL.RawQuery); err != nil {
		rejectProtocol(w, apperrors.ErrOAuthInvalidRequest)
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		rejectProtocol(w, apperrors.ErrOAuthInvalidRequest)
		return false
	}
	for _, values := range parameters {
		if len(values) != 1 {
			rejectProtocol(w, apperrors.ErrOAuthInvalidRequest)
			return false
		}
	}

	if parameters.Has("request_uri") {
		rejectProtocol(w, apperrors.ErrOAuthRequestURIUnsupported)
		return false
	}

	// 动态元数据授权只接受此端点支持的参数组合，单独检查嵌套请求和注册参数
	for _, key := range []string{"request", "resource", "registration"} {
		if _, exists := parameters[key]; exists {
			rejectProtocol(w, apperrors.ErrOAuthInvalidRequest)
			return false
		}
	}
	if mode := parameters.Get("response_mode"); mode != "" && mode != "query" && mode != "form_post" {
		rejectProtocol(w, apperrors.ErrOAuthInvalidRequest)
		return false
	}
	return true
}

// dynamicClientFlag 读取应用的动态注册标记，保留应用不存在时的查询结果
func dynamicClientFlag(ctx context.Context, id string) (bool, error) {
	var registered bool
	query := builder.Postgres().Select("dynamic").From("oidc_clients").Where(builder.Eq{"id": id})
	err := database.ScanBuilder(ctx, database.ForContext(ctx).DB().DB, query, &registered)
	return registered, err
}

// checkMetadataToken 验证与令牌关联的元数据版本
func checkMetadataToken(ctx context.Context, data *TokenData) error {
	if data.MetadataVersion == 0 && data.MetadataPolicyVersion == 0 {
		isDynamic, err := dynamicClientFlag(ctx, data.ClientID)
		if err != nil {
			return grantReadFailure(err, protocol.ErrInvalidGrant(), "oidc.token.metadata")
		}
		if isDynamic {
			return protocol.ErrInvalidGrant()
		}
		return nil
	}
	if err := dynamic.Check(ctx, data.ClientID, data.MetadataVersion, data.MetadataPolicyVersion); err != nil {
		return metadataGrantFailure(err, protocol.ErrInvalidGrant(), "oidc.token.metadata")
	}
	return nil
}
