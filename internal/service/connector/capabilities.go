package connector

import (
	"context"

	"git.ghink.net/ghink/cerunite-core/internal/repository"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"go.gh.ink/toolbox/data"
)

// Capabilities 检查某个数据库快照中是否包含公共连接器可用性信息
type Capabilities struct {
	// MessageDelivery 将每个通道和身份验证目的映射到发送方的可用性
	MessageDelivery map[string]map[string]bool
	// AvatarUploadEnabled 是否启用了头像连接器
	AvatarUploadEnabled bool
	// Captcha 包含启用的验证驱动程序的公共设置
	Captcha *PublicCaptcha
}

// PublicCaptcha 包含浏览器所需的验证设置
type PublicCaptcha struct {
	// Provider 标识验证驱动程序
	Provider string
	// PublicKey 在浏览器验证请求中识别网站
	PublicKey string
}

// PublicCapabilities 同时读取映射的投递和公共集成设置
func PublicCapabilities(ctx context.Context, applicationID string) (Capabilities, error) {
	result := Capabilities{MessageDelivery: map[string]map[string]bool{"email": {}, "sms": {}}}

	if database.ForContext(ctx) == nil {
		return result, capabilityFailure(apperrors.ErrConnectorsUnavailable, "connector.capabilities.read")
	}

	// 一次读取路由和启用的连接器，保证能力响应里的各个开关属于同一数据库快照
	query := data.StrConcat("WITH routes AS (", repository.MessageRouteSources, `)
		SELECT routes.*, (SELECT COALESCE(jsonb_agg(to_jsonb(c)), '[]') FROM (
			SELECT id,capability,kind,CASE WHEN capability='captcha' THEN configuration END AS configuration
			FROM connectors WHERE enabled AND capability IN ('email','sms','avatar','captcha')
		) c) AS available FROM routes`)
	var snapshot struct {
		repository.MessageRouteBindings `xorm:"extends"`
		Available                       []Record `xorm:"jsonb 'available'"`
	}
	if _, err := database.ForContext(ctx).Context(ctx).SQL(query, applicationID).Get(&snapshot); err != nil {
		return result, capabilityFailure(err, "connector.capabilities.read")
	}

	senders := map[string]string{}
	for _, record := range snapshot.Available {
		switch record.Capability {
		case "email", "sms":
			senders[record.ID] = record.Capability
		case "avatar":
			result.AvatarUploadEnabled = true
		case "captcha":
			result.Captcha = &PublicCaptcha{Provider: record.Kind, PublicKey: record.captchaPublicKey()}
		}
	}
	for channel, purposes := range result.MessageDelivery {
		for _, purpose := range []string{"login", "register", "reset", "contact"} {
			id := snapshot.Instance.Connector(snapshot.Application, channel, purpose)
			purposes[purpose] = senders[id] == channel
		}
	}
	return result, nil
}

// capabilityFailure 保留导致稳定公共故障的基础设施原因
func capabilityFailure(err error, operation string) error {
	return apperrors.WithContext(apperrors.WithCause(apperrors.ErrConnectorsUnavailable, err), operation)
}
