package oidc

import (
	"context"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"go.gh.ink/toolbox/data"
	"xorm.io/builder"
	"xorm.io/xorm"
)

// DiscoveryDocument 描述了配置的签发方及其支持的扩展功能
type DiscoveryDocument struct {
	*protocol.DiscoveryConfiguration
	// ClientIDMetadataDocumentSupported 记录是否启用了动态应用发现
	ClientIDMetadataDocumentSupported bool `json:"client_id_metadata_document_supported"`
	// FrontchannelLogoutSupported 记录签发方是否发送前端注销通知
	FrontchannelLogoutSupported bool `json:"frontchannel_logout_supported"`
	// FrontchannelLogoutSessionSupported 记录前端通道通知是否标识了会话
	FrontchannelLogoutSessionSupported bool `json:"frontchannel_logout_session_supported"`
}

// Discover 仅描述了由配置的运行环境实现的签发方功能
func Discover(ctx context.Context, engine *xorm.Engine, provider *op.Provider, storage *Storage, issuer string) (*DiscoveryDocument, error) {
	document := op.CreateDiscoveryConfig(op.ContextWithIssuer(ctx, issuer), provider, storage)
	document.ResponseTypesSupported = []string{"code"}
	document.ResponseModesSupported = []string{"query", "form_post"}
	document.GrantTypesSupported = []protocol.GrantType{protocol.GrantTypeCode, protocol.GrantTypeRefreshToken, protocol.GrantType(impersonationGrant)}
	document.DeviceAuthorizationEndpoint = ""

	// 当实例策略启用时，进行设备的授权宣传
	enabled, err := discoveryPolicyEnabled(ctx, engine, "oidc_device_policy")
	if err != nil {
		return nil, apperrors.WithContext(err, "oidc.discovery.device")
	}
	if enabled {
		document.DeviceAuthorizationEndpoint = data.StrConcat(issuer, "/device_authorization")
		document.GrantTypesSupported = append(document.GrantTypesSupported, protocol.GrantType(deviceGrant))
	}

	// 宣传支持的声明和动态应用策略
	document.IntrospectionEndpointAuthSigningAlgValuesSupported = nil
	document.RevocationEndpointAuthSigningAlgValuesSupported = nil
	document.ClaimsSupported = []string{
		"sid", "sub", "aud", "exp", "iat", "iss", "auth_time", "nonce", "acr", "amr", "at_hash", "azp",
		"preferred_username", "name", "picture", "given_name", "family_name", "middle_name", "nickname",
		"profile", "website", "gender", "birthdate", "zoneinfo", "locale", "address", "updated_at",
		"email", "email_verified", "phone_number", "phone_number_verified",
	}
	metadataEnabled, err := discoveryPolicyEnabled(ctx, engine, "oidc_metadata_policy")
	if err != nil {
		return nil, apperrors.WithContext(err, "oidc.discovery.metadata")
	}
	return &DiscoveryDocument{document, metadataEnabled, true, true}, nil
}

// discoveryPolicyEnabled 查询发现文档对应的策略开关，缺少策略记录时返回读取错误
func discoveryPolicyEnabled(ctx context.Context, engine *xorm.Engine, table string) (bool, error) {
	var enabled bool
	query := builder.Postgres().Select("enabled").From(table).Where(builder.Eq{"id": 1})
	err := database.ScanBuilder(ctx, engine.DB().DB, query, &enabled)
	return enabled, err
}
