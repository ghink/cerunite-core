package oidc

import (
	"context"
	"errors"
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"

	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// BoundDeviceInteraction 携带一个已通过浏览器 Cookie 验证的实时设备授权信息
type BoundDeviceInteraction struct {
	grant *deviceAuthorisation
}

// LoadDeviceInteraction 加载与当前浏览器关联的设备事务信息
func LoadDeviceInteraction(ctx context.Context, requestID, browser string) (*BoundDeviceInteraction, error) {
	var row struct {
		AuthorisationID string `xorm:"'authorisation_id'"`
		Binding         string
	}
	ok, e := database.ForContext(ctx).Context(ctx).Table("oidc_device_interactions").
		Cols("authorisation_id", "binding").
		Where("id=? AND expires_at>clock_timestamp()", requestID).Get(&row)
	if e != nil {
		return nil, e
	}

	// 只有交互记录绑定的浏览器可以读取设备授权提示
	if !ok || browser == "" || !security.Equal(row.Binding, security.Digest(browser)) {
		return nil, apperrors.WithContext(apperrors.ErrDeviceAuthorisationExpired, "oidc.device_bound")
	}

	var d deviceAuthorisation
	ok, e = database.ForContext(ctx).Context(ctx).ID(row.AuthorisationID).Get(&d)
	if e != nil {
		return nil, e
	}
	if !ok {
		return nil, apperrors.WithContext(apperrors.ErrDeviceAuthorisationExpired, "oidc.device_bound")
	}
	return &BoundDeviceInteraction{grant: &d}, nil
}

// boundDeviceClient 解决当前浏览器的交互策略，并识别已撤销的应用
func boundDeviceClient(tx *xorm.Session, id string) (*model.Client, *devicePolicy, error) {
	client, policy, err := lockDeviceClient(tx, id)
	if errors.Is(err, apperrors.ErrOAuthUnauthorisedClient) {
		err = apperrors.WithCause(apperrors.ErrDeviceAuthorisationExpired, err)
	}
	return client, policy, deviceAccountFailure(err, "device.client.lock")
}

// DescribeDeviceInteraction 读取设备提示信息以及当前账号要求
func DescribeDeviceInteraction(ctx context.Context, bound *BoundDeviceInteraction, accountToken string) (map[string]any, error) {
	d := bound.grant
	s, u, e := optionalBrowserSession(ctx, accountToken)
	if e != nil {
		return nil, e
	}

	// 阅读当前应用策略下的验证详情
	var client *model.Client
	var raw string
	var reauth, mfa bool
	prefix := data.StrConcat("device-user-code/v1:", d.ID, ":")
	err := database.Transact(ctx, database.ForContext(ctx), func(tx *xorm.Session) error {
		var p *devicePolicy
		var e error
		client, p, e = boundDeviceClient(tx, d.ClientID)
		if e != nil {
			return e
		}
		now, e := database.WallClock(tx)
		if e != nil {
			return deviceAccountFailure(e, "device.clock")
		}
		if !d.currentAt(client, p, now) {
			return apperrors.WithContext(apperrors.ErrDeviceAuthorisationExpired, "oidc.device_interaction")
		}

		raw, e = security.Open(d.UserCodeSealed)
		if e != nil {
			return apperrors.WithContext(apperrors.WithCause(apperrors.ErrInternal, e), "oidc.device_interaction")
		}
		if !strings.HasPrefix(raw, prefix) {
			return apperrors.WithContext(apperrors.ErrInternal, "oidc.device_interaction")
		}
		reauth, mfa = deviceNeeds(s, u, client, now)
		return nil
	})
	if err != nil {
		return nil, err
	}

	delivery, err := connector.DeliveryAvailability(ctx, client.ID)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"message_delivery": delivery, "device": true,
		"client": map[string]any{"client_id": client.ID, "name": client.Name, "name_i18n": client.NameI18n, "branding": client.Branding},
		"scopes": d.Scopes, "user_code": strings.TrimPrefix(raw, prefix), "status": d.Status,
		"authenticated": u != nil, "reauthenticate": reauth, "mfa_required": mfa,
	}, nil
}
