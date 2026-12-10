package admin

import (
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n/content"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/validate"
	"go.gh.ink/toolbox/data"
)

// clientPresentation 应用转换后的描述并识别无效的展示字段
func clientPresentation(req *ApplicationInput, client *model.Client) error {
	if client.NameI18n == nil {
		client.NameI18n = content.Text{}
	}

	if client.DescriptionI18n == nil {
		client.DescriptionI18n = content.Text{}
	}

	if req.NameI18n != nil {
		client.NameI18n = *req.NameI18n
	}

	if req.DescriptionI18n != nil {
		client.DescriptionI18n = *req.DescriptionI18n
	}

	if err := fieldTranslations("name_i18n", client.NameI18n, 80); err != nil {
		return err
	}

	if err := fieldTranslations("description_i18n", client.DescriptionI18n, 500); err != nil {
		return err
	}

	if req.Description != nil {
		client.Description = strings.TrimSpace(*req.Description)
	}

	// 在所有替换字段通过验证之前，保持现有的品牌快照不变

	if err := fieldText("description", client.Description, 0, 500); err != nil {
		return err
	}

	if req.Branding != nil {
		branding := *req.Branding

		if err := validateClientBranding(&branding); err != nil {
			return err
		}

		client.Branding = branding
	}

	return nil
}

// validateClientBranding 对品牌文本进行标准化处理，并独立验证每个公共地址
func validateClientBranding(branding *model.ApplicationBranding) error {
	branding.DisplayName = strings.TrimSpace(branding.DisplayName)

	if err := fieldText("branding.display_name", branding.DisplayName, 0, 80); err != nil {
		return err
	}

	if err := fieldTranslations("branding.display_name_i18n", branding.DisplayNameI18n, 80); err != nil {
		return err
	}

	for _, entry := range []struct {
		field string
		value *string
	}{
		{"logo_url", &branding.LogoURL}, {"dark_logo_url", &branding.DarkLogoURL},
		{"terms_url", &branding.TermsURL}, {"privacy_url", &branding.PrivacyURL},
	} {
		*entry.value = strings.TrimSpace(*entry.value)

		if err := publicConfigurationURL(data.StrConcat("branding.", entry.field), *entry.value); err != nil {
			return err
		}
	}

	return nil
}

// publicConfigurationURL 验证可选的公共 HTTPS 位置，同时不暴露其具体值
func publicConfigurationURL(field, value string) error {
	if value == "" {
		return nil
	}

	if !validate.PublicHTTPSURL(value, 2048) {
		return apperrors.WithField(apperrors.ErrFieldAddress, field)
	}

	return nil
}
