package admin

import (
	stdjson "encoding/json"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n/content"
	"go.gh.ink/json"
)

// machineClientInput 列出适用于机器凭据的应用配置
type machineClientInput struct {
	ExpectedRevision *int64                     `json:"expected_revision"`
	ApplicationType  *string                    `json:"application_type"`
	NameI18n         *content.Text              `json:"name_i18n"`
	DescriptionI18n  *content.Text              `json:"description_i18n"`
	Description      *string                    `json:"description"`
	Branding         *model.ApplicationBranding `json:"branding"`

	AllowDeviceAuthorisation          *bool    `json:"allow_device_authorization"`
	FrontchannelLogoutURI             *string  `json:"frontchannel_logout_uri"`
	FrontchannelLogoutSessionRequired *bool    `json:"frontchannel_logout_session_required"`
	BackchannelLogoutURI              *string  `json:"backchannel_logout_uri"`
	BackchannelLogoutSessionRequired  *bool    `json:"backchannel_logout_session_required"`
	AccessTokenSeconds                *int     `json:"access_token_seconds"`
	IDTokenSeconds                    *int     `json:"id_token_seconds"`
	RefreshTokenDays                  *int     `json:"refresh_token_days"`
	MaxSessionAgeSeconds              *int     `json:"max_session_age_seconds"`
	AllowWithoutPKCE                  *bool    `json:"allow_without_pkce"`
	RequireMFA                        *bool    `json:"require_mfa"`
	AllowedScopes                     []string `json:"allowed_scopes"`
	Name                              *string  `json:"name"`
	Kind                              *string  `json:"kind"`
	Redirects                         []string `json:"redirect_uris"`
	LogoutRedirects                   []string `json:"post_logout_redirect_uris"`
	Disabled                          *bool    `json:"disabled"`
}

// registration 将机器输入映射到共享应用用例中
func (input machineClientInput) registration() ApplicationInput {
	return ApplicationInput{
		ExpectedRevision:                  input.ExpectedRevision,
		ApplicationType:                   input.ApplicationType,
		NameI18n:                          input.NameI18n,
		DescriptionI18n:                   input.DescriptionI18n,
		Description:                       input.Description,
		Branding:                          input.Branding,
		AllowDeviceAuthorisation:          input.AllowDeviceAuthorisation,
		FrontchannelLogoutURI:             input.FrontchannelLogoutURI,
		FrontchannelLogoutSessionRequired: input.FrontchannelLogoutSessionRequired,
		BackchannelLogoutURI:              input.BackchannelLogoutURI,
		BackchannelLogoutSessionRequired:  input.BackchannelLogoutSessionRequired,

		// 映射可配置的令牌和应用设置
		AccessTokenSeconds:   input.AccessTokenSeconds,
		IDTokenSeconds:       input.IDTokenSeconds,
		RefreshTokenDays:     input.RefreshTokenDays,
		MaxSessionAgeSeconds: input.MaxSessionAgeSeconds,
		AllowWithoutPKCE:     input.AllowWithoutPKCE,
		RequireMFA:           input.RequireMFA,
		AllowedScopes:        input.AllowedScopes,
		Name:                 input.Name,
		Kind:                 input.Kind,
		Redirects:            input.Redirects,
		LogoutRedirects:      input.LogoutRedirects,
		Disabled:             input.Disabled,
	}
}

// DecodeMachineApplicationInput 验证数据库模式并生成共享操作输入
func DecodeMachineApplicationInput(raw []byte, update bool) (ApplicationInput, error) {
	input, err := decodeMachineClient(raw, update)
	return input.registration(), err
}

// decodeMachineClient 接受机器模式，并保留交互字段的拒绝选项
func decodeMachineClient(raw []byte, update bool) (machineClientInput, error) {
	var input machineClientInput
	if err := decodeConfiguration(raw, &input); err == nil {
		return input, nil
	}

	// 按完整的应用配置再读一次，以区分未知字段、无权设置的字段和不可修改的小程序身份
	var interactive ApplicationInput
	if err := decodeConfiguration(raw, &interactive); err != nil {
		return input, err
	}
	if update && interactive.MiniProgram != nil {
		return input, apperrors.WithField(apperrors.ErrPlatformIdentityImmutable, "mini_program")
	}
	if interactive.AllowImpersonation != nil || interactive.Messaging != nil || interactive.MiniProgram != nil {
		operation := "admin.client.create"
		if update {
			operation = "admin.client.update"
		}
		return input, apperrors.WithContext(apperrors.ErrAccessForbidden, operation)
	}

	// 走到这里时，三个仅供交互式客户端使用的字段均为 null 或缺省，可以移除后按机器客户端的字段重新解码
	var fields map[string]stdjson.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return input, apperrors.WithField(apperrors.ErrFieldJSON, "request")
	}
	delete(fields, "allow_impersonation")
	delete(fields, "messaging")
	delete(fields, "mini_program")
	filtered, err := json.Marshal(fields)
	if err != nil {
		return input, apperrors.WithField(apperrors.ErrFieldJSON, "request")
	}
	err = decodeConfiguration(filtered, &input)
	return input, err
}
