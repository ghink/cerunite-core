package handler

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n"
	"go.gh.ink/toolbox/data"
)

// fieldValidationCase 标识一个被拒绝的应用字段及其预期的规则
type fieldValidationCase struct {
	name             string
	field            string
	payload          map[string]any
	fault            *apperrors.Fault
	minimum, maximum int
}

// TestApplicationFieldValidation 通过配置边界检查精确的私有失败情况
func TestApplicationFieldValidation(t *testing.T) {
	// 在检查本地化失败情况的同时，重复使用每个授权的应用程序
	for _, mode := range []string{"browser", "machine"} {
		t.Run(mode, func(t *testing.T) {
			// 针对所有失败的规则，使用相同的持久化应用和操作者权限进行验证
			base := newBoundaryFixture(t)
			console := newAdminUserFixture(t, base.app)
			token := ""

			if mode == "machine" {
				machine := newManagementFixture(t, base.app)
				id, secret := machine.create()
				token = machine.issue(id, secret)
			}

			created := console.call("POST", "/clients", map[string]any{"name": "Validation fixture", "kind": "public",
				"redirect_uris": []string{"https://app.example.test/callback"}}, 200)
			id := created["client_id"].(string)
			before := validationClient(t, id)

			for _, locale := range []string{"en", "zh-CN"} {
				for _, test := range fieldValidationCases() {
					t.Run(data.StrConcat(locale, "/", test.name), func(t *testing.T) {
						response := configurationValidationRequest(t, console, token, data.StrConcat("/clients/", id), locale, test.payload)
						data, _ := response["data"].(map[string]any)
						detail, ok := data["validation"].(map[string]any)

						if !ok || response["error_key"] != "field_validation" || detail["field"] != test.field ||
							response["msg"] != i18n.Error(locale, test.fault.Code()) {
							t.Fatal("application validation lost its field, rule or translation", test.name)
						}

						if test.maximum != 0 && (detail["minimum"] != float64(test.minimum) || detail["maximum"] != float64(test.maximum)) {
							t.Fatal("application validation lost its inclusive limits", test.name)
						}

						raw, _ := json.Marshal(response)

						if strings.Contains(string(raw), "private-rejected-value") {
							t.Fatal("application validation disclosed the rejected value")
						}
					})
				}
			}

			if after := validationClient(t, id); !reflect.DeepEqual(before, after) || configurationAuditCount(t, "admin.client_updated", id) != 0 {
				t.Fatal("rejected validation mutated the application or committed an audit")
			}
		})
	}
}

// validationClient 读取完整保存的应用以进行拒绝操作，进行原子性验证
func validationClient(t *testing.T, id string) model.Client {
	t.Helper()
	var client model.Client

	if found, err := database.E.ID(id).Get(&client); err != nil || !found {
		t.Fatal("validation application missing", err)
	}

	return client
}

// fieldValidationCases 涵盖独立的标量、回调、展示规则以及策略规则
func fieldValidationCases() []fieldValidationCase {
	cases := append(applicationBasicsValidation(), applicationPresentationValidation()...)
	cases = append(cases, applicationPolicyValidation()...)
	return append(cases, applicationValidationBounds()...)
}

// applicationBasicsValidation 列举标量类型和回调拒绝规则
func applicationBasicsValidation() []fieldValidationCase {
	return []fieldValidationCase{

		{"empty-name", "name", map[string]any{"name": " "}, apperrors.ErrFieldTextLength, 1, 80},

		{"long-name", "name", map[string]any{"name": strings.Repeat("n", 81)}, apperrors.ErrFieldTextLength, 1, 80},

		{"kind", "kind", map[string]any{"kind": "private-rejected-value"}, apperrors.ErrApplicationTypeImmutable, 0, 0},

		{"category", "application_type", map[string]any{"application_type": "private-rejected-value"}, apperrors.ErrFieldChoice, 0, 0},

		{"profile", "application_type", map[string]any{"application_type": "traditional_web"}, apperrors.ErrFieldIncompatible, 0, 0},

		{"callback", "redirect_uris", map[string]any{"redirect_uris": []string{"http://private-rejected-value.test/"}}, apperrors.ErrFieldAddress, 0, 0},

		{
			"duplicate-callback",
			"redirect_uris",
			map[string]any{"redirect_uris": []string{"https://app.example.test/callback", "https://app.example.test/callback"}},
			apperrors.ErrFieldDuplicate,
			0,
			0,
		},

		{"callback-count", "redirect_uris", map[string]any{"redirect_uris": make([]string, 21)}, apperrors.ErrFieldCollectionSize, 0, 20},

		{
			"logout-callback",
			"post_logout_redirect_uris",
			map[string]any{"post_logout_redirect_uris": []string{"javascript:private-rejected-value"}},
			apperrors.ErrFieldAddress,
			0,
			0,
		},
	}
}

// applicationPresentationValidation 枚举翻译后的文本和品牌拒绝规则
func applicationPresentationValidation() []fieldValidationCase {
	return []fieldValidationCase{

		{"translated-name", "name_i18n", map[string]any{"name_i18n": map[string]string{"bad_tag": "private-rejected-value"}}, apperrors.ErrFieldTranslations, 0, 0},

		{
			"translated-description",
			"description_i18n.en",
			map[string]any{"description_i18n": map[string]string{"en": strings.Repeat("d", 501)}},
			apperrors.ErrFieldTextLength,
			0,
			500,
		},

		{"description", "description", map[string]any{"description": strings.Repeat("d", 501)}, apperrors.ErrFieldTextLength, 0, 500},

		{
			"brand-name",
			"branding.display_name",
			map[string]any{"branding": map[string]any{"display_name": strings.Repeat("b", 81)}},
			apperrors.ErrFieldTextLength,
			0,
			80,
		},

		{
			"brand-translation",
			"branding.display_name_i18n",
			map[string]any{"branding": map[string]any{"display_name_i18n": map[string]string{"bad_tag": "private-rejected-value"}}},
			apperrors.ErrFieldTranslations,
			0,
			0,
		},
	}
}

// applicationPolicyValidation 列举注销和授权策略拒绝规则
func applicationPolicyValidation() []fieldValidationCase {
	// 独立于作用域和凭证选择，检查端点前提条件
	return []fieldValidationCase{

		{
			"front-origin",
			"frontchannel_logout_uri",
			map[string]any{"frontchannel_logout_uri": "https://private-rejected-value.test/logout"},
			apperrors.ErrFieldCallbackOrigin,
			0,
			0,
		},

		{
			"front-query",
			"frontchannel_logout_uri",
			map[string]any{"frontchannel_logout_uri": "https://app.example.test/logout?sid=private-rejected-value"},
			apperrors.ErrFieldNotificationQuery,
			0,
			0,
		},

		{
			"front-session",
			"frontchannel_logout_session_required",
			map[string]any{"frontchannel_logout_session_required": true},
			apperrors.ErrFieldNotificationRequired,
			0,
			0,
		},

		{"back-address", "backchannel_logout_uri", map[string]any{"backchannel_logout_uri": "http://private-rejected-value.test/"}, apperrors.ErrFieldAddress, 0, 0},

		{
			"back-session",
			"backchannel_logout_session_required",
			map[string]any{"backchannel_logout_session_required": true},
			apperrors.ErrFieldNotificationRequired,
			0,
			0,
		},

		{"pkce", "allow_without_pkce", map[string]any{"allow_without_pkce": true}, apperrors.ErrFieldIncompatible, 0, 0},

		{"required-scope", "allowed_scopes", map[string]any{"allowed_scopes": []string{"profile"}}, apperrors.ErrFieldOpenIDRequired, 0, 0},

		{"scope-option", "allowed_scopes", map[string]any{"allowed_scopes": []string{"openid", "private-rejected-value"}}, apperrors.ErrFieldChoice, 0, 0},
	}
}

// applicationValidationBounds 覆盖每个生命周期范围的所有方面以及每个品牌地址
func applicationValidationBounds() []fieldValidationCase {
	var cases []fieldValidationCase

	for _, item := range []struct {
		field            string
		minimum, maximum int
	}{
		{"access_token_seconds", 60, 3600}, {"id_token_seconds", 60, 3600}, {"refresh_token_days", 1, 90}, {"max_session_age_seconds", 0, 7776000},
	} {
		for name, value := range map[string]int{"minimum": item.minimum - 1, "maximum": item.maximum + 1} {
			cases = append(cases, fieldValidationCase{data.StrConcat(item.field, "-", name), item.field, map[string]any{item.field: value},
				apperrors.ErrFieldNumberRange, item.minimum, item.maximum})
		}
	}

	for _, field := range []string{"logo_url", "dark_logo_url", "terms_url", "privacy_url"} {
		cases = append(cases, fieldValidationCase{field, data.StrConcat("branding.", field),
			map[string]any{"branding": map[string]string{field: "https://private-rejected-value@app.example.test/"}}, apperrors.ErrFieldAddress, 0, 0})
	}

	return cases
}
