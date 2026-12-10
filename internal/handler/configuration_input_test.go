package handler

import (
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"go.gh.ink/toolbox/data"
)

// TestConfigurationInputValidation 验证请求正文格式错误及已知嵌套字段的类型错误不会在响应中回显未知字段名
func TestConfigurationInputValidation(t *testing.T) {
	for _, mode := range []string{"browser", "machine"} {
		t.Run(mode, func(t *testing.T) {
			base := newBoundaryFixture(t)
			console := newAdminUserFixture(t, base.app)
			token := ""

			if mode == "machine" {
				machine := newManagementFixture(t, base.app)
				id, secret := machine.create()
				token = machine.issue(id, secret)
			}

			created := console.call("POST", "/clients", map[string]any{"name": "Input fixture", "kind": "public"}, 200)
			path := data.StrConcat("/clients/", created["client_id"].(string))

			for _, test := range configurationBodyCases() {
				t.Run(test.name, func(t *testing.T) {
					response := configurationValidationRawRequest(t, console, token, "PATCH", path, "en", []byte(test.raw))
					requireFieldValidation(t, response, "en", fieldValidationCase{name: test.name, field: test.field, fault: test.fault})
				})
			}

			response := configurationValidationRawRequest(t, console, token, "POST", "/clients", "en", []byte(
				`{"name":"Confidential fixture","kind":"confidential","redirect_uris":["https://app.example.test/callback"],"allow_device_authorization":true}`))
			requireFieldValidation(t, response, "en", fieldValidationCase{field: "allow_device_authorization", fault: apperrors.ErrFieldIncompatible})
		})
	}
}

// configurationBodyCase 将无效的原始主体与其安全的模式位置进行配对
type configurationBodyCase struct {
	name, field, raw string
	fault            *apperrors.Fault
}

// configurationBodyCases 区分语法、属性和嵌套类型错误
func configurationBodyCases() []configurationBodyCase {
	return []configurationBodyCase{
		{"syntax", "request", `{"name":`, apperrors.ErrFieldJSON},
		{"array", "request", `[]`, apperrors.ErrFieldJSON},
		{"null", "request", `null`, apperrors.ErrFieldJSON},
		{"encoding", "request", "{\"name\":\"\xff\"}", apperrors.ErrFieldJSON},
		{"name-type", "name", `{"name":42}`, apperrors.ErrFieldType},
		{"number-type", "access_token_seconds", `{"access_token_seconds":"private-rejected-value"}`, apperrors.ErrFieldType},
		{"boolean-type", "disabled", `{"disabled":"false"}`, apperrors.ErrFieldType},
		{"list-type", "redirect_uris", `{"redirect_uris":[12]}`, apperrors.ErrFieldType},
		{"unknown", "request", `{"private_secret":"private-rejected-value"}`, apperrors.ErrFieldUnknown},
		{"nested-unknown", "branding", `{"branding":{"private_secret":"private-rejected-value"}}`, apperrors.ErrFieldUnknown},
		{"nested-type", "branding.display_name", `{"branding":{"display_name":{}}}`, apperrors.ErrFieldType},
		{"map-type", "name_i18n", `{"name_i18n":{"private_secret":42}}`, apperrors.ErrFieldType},
	}
}

// TestSettingsInputValidation 定位所需的修订内容，并拒绝不支持的嵌套模板属性
func TestSettingsInputValidation(t *testing.T) {
	base := newBoundaryFixture(t)
	console := newAdminUserFixture(t, base.app)

	for _, test := range []configurationBodyCase{
		{"null-body", "request", `null`, apperrors.ErrFieldJSON},
		{"trailing-value", "request", `{"expected_revision":0} true`, apperrors.ErrFieldJSON},
		{"missing-revision", "expected_revision", `{}`, apperrors.ErrFieldRequired},
		{"null-revision", "expected_revision", `{"expected_revision":null}`, apperrors.ErrFieldRequired},
		{"revision-type", "expected_revision", `{"expected_revision":"private-rejected-value"}`, apperrors.ErrFieldType},
		{"revision-range", "expected_revision", `{"expected_revision":-1}`, apperrors.ErrFieldNumberRange},
		{"number-type", "min_length", `{"expected_revision":0,"min_length":12.5}`, apperrors.ErrFieldType},
		{"unknown", "request", `{"expected_revision":0,"private_secret":"private-rejected-value"}`, apperrors.ErrFieldUnknown},
		{"nested-unknown", "code_mail_templates", `{"expected_revision":0,"code_mail_templates":{"en":{"private_secret":true}}}`, apperrors.ErrFieldUnknown},
		{"nested-type", "code_mail_templates.subject", `{"expected_revision":0,"code_mail_templates":{"en":{"subject":42}}}`, apperrors.ErrFieldType},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := configurationValidationRawRequest(t, console, "", "PATCH", "/settings", "en", []byte(test.raw))
			requireFieldValidation(t, response, "en", fieldValidationCase{name: test.name, field: test.field, fault: test.fault})
		})
	}
}
