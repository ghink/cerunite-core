package handler

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httpfault"
	"go.gh.ink/toolbox/data"
)

// TestSettingsFieldValidation 验证策略校验会指出具体字段，失败时已提交的设置和审计记录保持原状
func TestSettingsFieldValidation(t *testing.T) {
	base := newBoundaryFixture(t)
	console := newAdminUserFixture(t, base.app)
	before := console.call("GET", "/settings", nil, 200)

	for _, locale := range []string{"en", "zh-CN"} {
		for _, test := range settingsValidationCases() {
			t.Run(data.StrConcat(locale, "/", test.name), func(t *testing.T) {
				test.payload["expected_revision"] = before["revision"]
				status, _, _ := httpfault.Classify(test.fault)
				response := configurationValidationRequest(t, console, "", "/settings", locale, test.payload, status)
				requireFieldValidation(t, response, locale, test)
			})
		}
	}

	after := console.call("GET", "/settings", nil, 200)

	if !reflect.DeepEqual(before, after) || configurationAuditCount(t, "admin.settings_updated", "instance") != 0 {
		t.Fatal("failed field validation changed settings or committed a success audit")
	}
}

// requireFieldValidation 验证本地化字段的所有权、范围元数据以及拒绝值的隐私性
func requireFieldValidation(t *testing.T, response map[string]any, locale string, test fieldValidationCase) {
	t.Helper()
	status, _, _ := httpfault.Classify(test.fault)
	data, _ := response["data"].(map[string]any)
	detail, ok := data["validation"].(map[string]any)

	if !ok || response["code"] != float64(status) || response["error_key"] != "field_validation" || detail["field"] != test.field ||
		response["msg"] != i18n.Error(locale, test.fault.Code()) {
		t.Fatal("configuration validation lost its field, rule or translation", test.name, detail["field"], response["msg"])
	}

	if test.maximum != 0 && (detail["minimum"] != float64(test.minimum) || detail["maximum"] != float64(test.maximum)) {
		t.Fatal("configuration validation lost its inclusive limits", test.name)
	}

	raw, _ := json.Marshal(response)

	if strings.Contains(string(raw), "private-rejected-value") || strings.Contains(string(raw), "private_secret") {
		t.Fatal("configuration validation disclosed a rejected value or unknown property")
	}
}

// settingsValidationCases 结合独立的身份、投递和模板约束
func settingsValidationCases() []fieldValidationCase {
	cases := append(settingsNumberValidation(), settingsTextValidation()...)
	cases = append(cases, settingsAddressValidation()...)
	cases = append(cases, mailTemplateValidationCases()...)
	cases = append(cases, smsTemplateValidationCases()...)
	return append(cases, settingsDependencyValidation()...)
}

// settingsNumberValidation 同时检查每个数值策略范围的上下限
func settingsNumberValidation() []fieldValidationCase {
	var cases []fieldValidationCase

	for _, entry := range []struct {
		field            string
		minimum, maximum int
	}{

		{"min_length", 12, 96}, {"min_classes", 0, 4}, {"password_max_age_days", 0, 9999},

		{"lockout_attempts", 3, 100}, {"lockout_minutes", 1, 1440}, {"lockout_window_minutes", 1, 1440},
		{"account_session_minutes", 1, 129600}, {"admin_session_minutes", 1, 1440}, {"retention_batch", 100, 100000},
	} {
		for name, value := range map[string]int{"minimum": entry.minimum - 1, "maximum": entry.maximum + 1} {
			cases = append(cases, fieldValidationCase{data.StrConcat(entry.field, "-", name), entry.field, map[string]any{entry.field: value},
				apperrors.ErrFieldNumberRange, entry.minimum, entry.maximum})
		}
	}

	return cases
}

// settingsTextValidation 验证品牌、翻译和屏蔽词限制情况
func settingsTextValidation() []fieldValidationCase {
	return []fieldValidationCase{

		{"empty-brand", "brand_name", map[string]any{"brand_name": ""}, apperrors.ErrFieldTextLength, 1, 80},

		{"blank-brand", "brand_name", map[string]any{"brand_name": "  "}, apperrors.ErrFieldRequired, 0, 0},

		{"brand-length", "brand_name", map[string]any{"brand_name": strings.Repeat("n", 81)}, apperrors.ErrFieldTextLength, 1, 80},

		{"brand-control", "brand_name", map[string]any{"brand_name": "private-rejected-value\ntext"}, apperrors.ErrFieldText, 0, 0},

		{"tagline-length", "brand_tagline", map[string]any{"brand_tagline": strings.Repeat("t", 161)}, apperrors.ErrFieldTextLength, 0, 160},

		{"tagline-control", "brand_tagline", map[string]any{"brand_tagline": "private-rejected-value\u202e"}, apperrors.ErrFieldText, 0, 0},

		{
			"brand-translation",
			"brand_name_i18n",
			map[string]any{"brand_name_i18n": map[string]string{"private_secret": "value"}},
			apperrors.ErrFieldTranslations,
			0,
			0,
		},

		{
			"tagline-translation",
			"brand_tagline_i18n.en",
			map[string]any{"brand_tagline_i18n": map[string]string{"en": strings.Repeat("t", 161)}},
			apperrors.ErrFieldTextLength,
			0,
			160,
		},

		{"empty-language", "brand_name_i18n", map[string]any{"brand_name_i18n": map[string]string{"": "value"}}, apperrors.ErrFieldTranslations, 0, 0},

		{"word-count", "block_words", map[string]any{"block_words": make([]string, 101)}, apperrors.ErrFieldCollectionSize, 0, 100},

		{"word-length", "block_words", map[string]any{"block_words": []string{strings.Repeat("w", 129)}}, apperrors.ErrFieldTextLength, 0, 128},
	}
}

// settingsAddressValidation 标识每个公共位置和域名列表错误
func settingsAddressValidation() []fieldValidationCase {
	var cases []fieldValidationCase

	for _, field := range []string{"brand_logo_url", "brand_logo_light_url", "brand_favicon_url", "terms_url", "privacy_url"} {
		cases = append(cases, fieldValidationCase{field, field, map[string]any{field: "https://private-rejected-value@app.example.test/"},
			apperrors.ErrFieldAddress, 0, 0})
	}

	for _, field := range []string{"allowed_email_domains", "blocked_email_domains"} {
		cases = append(cases, fieldValidationCase{
			data.StrConcat(field, "-format"),
			field,
			map[string]any{field: []string{"private-rejected-value/path"}},
			apperrors.ErrEmailDomainInvalid,
			0,
			0,
		},
			fieldValidationCase{data.StrConcat(field, "-count"), field, map[string]any{field: make([]string, 101)}, apperrors.ErrFieldCollectionSize, 0, 100})
	}

	return cases
}

// settingsDependencyValidation 检查投递开关、连接器选择器以及默认模板的可用性
func settingsDependencyValidation() []fieldValidationCase {
	// 独立地缺少先决条件且无法识别路由选择器
	return []fieldValidationCase{

		{"default-language", "default_locale", map[string]any{"default_locale": "private_secret"}, apperrors.ErrFieldChoice, 0, 0},

		{"default-template", "code_mail_templates", map[string]any{"default_locale": "fr"}, apperrors.ErrDefaultMailTemplateRequired, 0, 0},

		{
			"security-email",
			"security_notifications",
			map[string]any{"security_notifications": true, "message_routes": map[string]any{}},
			apperrors.ErrSecurityEmailConnectorRequired,
			0,
			0,
		},

		{"security-sms", "security_notifications_sms", map[string]any{"security_notifications_sms": true}, apperrors.ErrSecuritySMSConnectorRequired, 0, 0},

		{
			"password-recovery",
			"password_max_age_days",
			map[string]any{"password_max_age_days": 30, "message_routes": map[string]any{}},
			apperrors.ErrPasswordRecoveryChannelRequired,
			0,
			0,
		},

		{"breach-provider", "breach_check", map[string]any{"breach_check": true}, apperrors.ErrBreachConnectorRequired, 0, 0},

		{
			"route-purpose",
			"message_routes.email",
			map[string]any{"message_routes": map[string]any{"email": map[string]string{"private_secret": ""}}},
			apperrors.ErrFieldChoice,
			0,
			0,
		},

		{
			"route-identifier",
			"message_routes.email.login",
			map[string]any{"message_routes": map[string]any{"email": map[string]string{"login": "private-rejected-value"}}},
			apperrors.ErrFieldChoice,
			0,
			0,
		},
	}
}
