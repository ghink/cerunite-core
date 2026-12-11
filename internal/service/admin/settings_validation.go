package admin

import (
	"net/url"
	"strings"
	"unicode"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"go.gh.ink/toolbox/data"
)

// validateIdentitySettings 在发布之前验证合并后的实例策略
func validateIdentitySettings(settings *policy.Settings) error {
	if settings.LoginPreference != policy.LoginPassword && settings.LoginPreference != policy.LoginCode {
		return apperrors.WithField(apperrors.ErrFieldChoice, "login_preference")
	}

	// 利用会话发放和定时清理所实施的限制
	for _, administrator := range []bool{false, true} {
		if _, err := settings.BrowserSessionLifetime(administrator); err != nil {
			return err
		}
	}
	if err := settings.ValidateRetentionBatch(); err != nil {
		return err
	}

	for _, entry := range []struct {
		field                   string
		value, minimum, maximum int
	}{
		{"min_length", settings.MinLength, 12, 96}, {"min_classes", settings.MinClasses, 0, 4},
		{"password_max_age_days", settings.PasswordMaxAgeDays, 0, 9999}, {"lockout_attempts", settings.LockoutAttempts, 3, 100},
		{"lockout_minutes", settings.LockoutMinutes, 1, 1440}, {"lockout_window_minutes", settings.LockoutWindowMinutes, 1, 1440},
	} {
		if err := fieldNumber(entry.field, entry.value, entry.minimum, entry.maximum); err != nil {
			return err
		}
	}

	if err := validateSettingsBranding(settings); err != nil {
		return err
	}

	if len(settings.BlockWords) > 100 {
		return apperrors.WithFieldRange(apperrors.ErrFieldCollectionSize, "block_words", 0, 100)
	}

	for _, word := range settings.BlockWords {
		if len(word) > 128 {
			return apperrors.WithFieldByteRange(apperrors.ErrFieldTextLength, "block_words", 0, 128)
		}
	}

	if err := validateEmailDomains("allowed_email_domains", settings.AllowedEmailDomains); err != nil {
		return err
	}

	return validateEmailDomains("blocked_email_domains", settings.BlockedEmailDomains)
}

// validateSettingsBranding 检查实例显示文本和公开的 HTTPS 位置
func validateSettingsBranding(settings *policy.Settings) error {
	if err := fieldText("brand_name", settings.BrandName, 1, 80); err != nil {
		return err
	}

	settings.BrandName = strings.TrimSpace(settings.BrandName)

	if settings.BrandName == "" {
		return apperrors.WithField(apperrors.ErrFieldRequired, "brand_name")
	}

	if err := fieldText("brand_tagline", settings.BrandTagline, 0, 160); err != nil {
		return err
	}

	// 除长度外，还要排除品牌文字中会改变排版的控制字符
	for _, entry := range []struct{ field, value string }{{"brand_name", settings.BrandName}, {"brand_tagline", settings.BrandTagline}} {
		for _, character := range entry.value {
			if unicode.IsControl(character) || unicode.Is(unicode.Cf, character) {
				return apperrors.WithField(apperrors.ErrFieldText, entry.field)
			}
		}
	}

	for _, entry := range []struct{ field, value string }{
		{"brand_logo_url", settings.BrandLogoURL}, {"brand_logo_light_url", settings.BrandLogoLightURL},
		{"brand_favicon_url", settings.BrandFaviconURL}, {"terms_url", settings.TermsURL}, {"privacy_url", settings.PrivacyURL},
	} {
		if err := publicConfigurationURL(entry.field, entry.value); err != nil {
			return err
		}
	}

	return nil
}

// validateEmailDomains 对有限域列表进行规范化处理，并在拒绝时识别其所属字段
func validateEmailDomains(field string, domains []string) error {
	if len(domains) > 100 {
		return apperrors.WithFieldRange(apperrors.ErrFieldCollectionSize, field, 0, 100)
	}

	for index, domain := range domains {
		value := strings.ToLower(strings.TrimSpace(domain))
		parsed, err := url.Parse(data.StrConcat("https://", value))

		if err != nil || value == "" || parsed.Hostname() != value || parsed.Path != "" || parsed.User != nil || strings.ContainsAny(value, "* \r\n") {
			return apperrors.WithField(apperrors.ErrEmailDomainInvalid, field)
		}

		domains[index] = value
	}

	return nil
}
