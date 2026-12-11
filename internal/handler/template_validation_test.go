package handler

import (
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"go.gh.ink/toolbox/data"
	"go.gh.ink/toolbox/xfmt"
)

// TestHTMLOnlyTemplatePersistence 核对实例和应用都能写入并完整读回只有 HTML 的大模板
func TestHTMLOnlyTemplatePersistence(t *testing.T) {
	base := newBoundaryFixture(t)
	console := newAdminUserFixture(t, base.app)
	markup := data.StrConcat("<p>{{code}}</p>", strings.Repeat("A", 1100<<10))
	templates := map[string]map[string]string{"zh-CN": {"subject": "验证码", "html": markup}}
	settings := map[string]any{"code_mail_templates": templates}
	revision := console.call("GET", "/settings", nil, 200)["revision"]
	console.call("PATCH", "/settings", map[string]any{"expected_revision": revision, "code_mail_templates": templates}, 200)
	requireStoredMailHTML(t, console.call("GET", "/settings", nil, 200), markup)

	created := console.call("POST", "/clients", map[string]any{"name": "Email design", "kind": "public", "messaging": settings}, 200)
	path := data.StrConcat("/clients/", created["client_id"].(string))
	client := console.call("GET", path, nil, 200)
	requireStoredMailHTML(t, client["messaging"].(map[string]any), markup)
	updated := data.StrConcat(markup, "<p>第二版</p>")
	templates["zh-CN"]["html"] = updated
	console.call("PATCH", path, map[string]any{"expected_revision": client["revision"], "messaging": settings}, 200)
	client = console.call("GET", path, nil, 200)
	requireStoredMailHTML(t, client["messaging"].(map[string]any), updated)
}

// requireStoredMailHTML 检查保存后的正文，避免在失败信息里输出整个模板
func requireStoredMailHTML(t *testing.T, settings map[string]any, markup string) {
	t.Helper()
	template := settings["code_mail_templates"].(map[string]any)["zh-CN"].(map[string]any)
	if template["html"] != markup || template["body"] != "" {
		t.Fatal("stored mail template changed")
	}
}

// mailTemplateValidationCases 使用一种有效的独立默认语言来验证每个电子邮件字段
func mailTemplateValidationCases() []fieldValidationCase {
	// 在检查包含的语言映射之前，先覆盖模板字段
	var cases []fieldValidationCase

	for _, item := range []struct {
		name, field      string
		template         model.MailTemplate
		fault            *apperrors.Fault
		minimum, maximum int
	}{

		{"empty-subject", "subject", model.MailTemplate{Body: "{{code}}"}, apperrors.ErrFieldTextLength, 1, 200},

		{"long-subject", "subject", model.MailTemplate{Subject: strings.Repeat("s", 201), Body: "{{code}}"}, apperrors.ErrFieldTextLength, 1, 200},

		{"subject-control", "subject", model.MailTemplate{Subject: "private-rejected-value\r\n", Body: "{{code}}"}, apperrors.ErrFieldText, 0, 0},

		{
			"long-body",
			"body",
			model.MailTemplate{Subject: "Verification", Body: data.StrConcat("{{code}}", strings.Repeat("b", 4000))},
			apperrors.ErrFieldTextLength,
			0,
			4000,
		},

		{"empty-bodies", "body", model.MailTemplate{Subject: "Code", HTML: "   "}, apperrors.ErrFieldCodeRequired, 0, 0},
		{"missing-code", "body", model.MailTemplate{Subject: "Verification", Body: "private-rejected-value"}, apperrors.ErrFieldCodeRequired, 0, 0},

		{"html-code", "html", model.MailTemplate{Subject: "Verification", Body: "{{code}}", HTML: "<p>missing</p>"}, apperrors.ErrFieldCodeRequired, 0, 0},
		{"html-variable", "html", model.MailTemplate{Subject: "Verification", Body: "{{code}}", HTML: "<p>{{code}} {{unknown}}</p>"},
			apperrors.ErrTemplateVariableInvalid, 0, 0},
		{"html-size", "html", model.MailTemplate{Subject: "Verification", Body: "{{code}}", HTML: strings.Repeat("x", model.MaxMailHTMLBytes+1)},
			apperrors.ErrFieldTextLength, 0, model.MaxMailHTMLBytes},

		{"subject-variable", "subject", model.MailTemplate{Subject: "{{private_secret}}", Body: "{{code}}"}, apperrors.ErrTemplateVariableInvalid, 0, 0},

		{"body-variable", "body", model.MailTemplate{Subject: "Verification", Body: "{{code}} {{private_secret}}"}, apperrors.ErrTemplateVariableInvalid, 0, 0},
	} {
		templates := policy.Defaults().CodeMailTemplates
		templates["fr"] = item.template
		cases = append(cases, fieldValidationCase{data.StrConcat("mail-", item.name), data.StrConcat("code_mail_templates.fr.", item.field),
			map[string]any{"default_locale": "en", "code_mail_templates": templates}, item.fault, item.minimum, item.maximum})
	}

	templates := policy.Defaults().CodeMailTemplates
	templates["private_secret"] = templates["en"]
	cases = append(cases, fieldValidationCase{"mail-language", "code_mail_templates", map[string]any{"code_mail_templates": templates},
		apperrors.ErrFieldTranslations, 0, 0})
	templates = policy.Defaults().CodeMailTemplates

	for index := range 50 {
		templates[xfmt.Sprintf("extra-%d", index)] = templates["en"]
	}

	cases = append(cases, fieldValidationCase{"mail-count", "code_mail_templates", map[string]any{"code_mail_templates": templates},
		apperrors.ErrFieldCollectionSize, 1, 50})
	return cases
}

// smsTemplateValidationCases 区分提供方身份、显示文本和参数约定
func smsTemplateValidationCases() []fieldValidationCase {
	var cases []fieldValidationCase

	for _, item := range []struct {
		name, field      string
		template         model.SMSTemplate
		fault            *apperrors.Fault
		minimum, maximum int
	}{

		{"template-id", "template_id", model.SMSTemplate{ID: "private-rejected-value?"}, apperrors.ErrFieldChoice, 0, 0},

		{"sign-length", "sign_name", model.SMSTemplate{SignName: strings.Repeat("s", 81)}, apperrors.ErrFieldTextLength, 0, 80},

		{"sign-control", "sign_name", model.SMSTemplate{SignName: "private-rejected-value\n"}, apperrors.ErrFieldText, 0, 0},

		{"parameter-name", "parameters", model.SMSTemplate{Parameters: map[string]string{"private_secret?": "code"}}, apperrors.ErrFieldParameterName, 0, 0},

		{"parameter-value", "parameters", model.SMSTemplate{Parameters: map[string]string{"otp": "private-rejected-value"}}, apperrors.ErrFieldChoice, 0, 0},

		{"parameter-code", "parameters", model.SMSTemplate{Parameters: map[string]string{"brand": "brand"}}, apperrors.ErrFieldCodeRequired, 0, 0},

		{
			"parameter-order",
			"parameter_order",
			model.SMSTemplate{Parameters: map[string]string{"otp": "code", "ttl": "minutes"}, ParameterOrder: []string{"otp", "otp"}},
			apperrors.ErrFieldParameterOrder,
			0,
			0,
		},
	} {
		templates := policy.DefaultSMSTemplates()
		templates["en"]["login"] = item.template
		cases = append(cases, fieldValidationCase{data.StrConcat("sms-", item.name), data.StrConcat("sms_templates.en.login.", item.field),
			map[string]any{"sms_templates": templates}, item.fault, item.minimum, item.maximum})
	}

	return append(cases, smsCollectionValidationCases()...)
}

// smsCollectionValidationCases 检查缺失的目的、语言标识符以及有界参数映射
func smsCollectionValidationCases() []fieldValidationCase {
	var cases []fieldValidationCase
	templates := policy.DefaultSMSTemplates()
	delete(templates["en"], "login")
	cases = append(cases, fieldValidationCase{"sms-purpose-count", "sms_templates.en", map[string]any{"sms_templates": templates},
		apperrors.ErrFieldCollectionSize, 5, 5})
	templates = policy.DefaultSMSTemplates()
	delete(templates["en"], "login")
	templates["en"]["private_secret"] = model.SMSTemplate{}
	cases = append(cases, fieldValidationCase{"sms-purpose", "sms_templates.en.login", map[string]any{"sms_templates": templates},
		apperrors.ErrFieldRequired, 0, 0})
	templates = policy.DefaultSMSTemplates()
	templates["private_secret"] = templates["en"]
	cases = append(cases, fieldValidationCase{"sms-language", "sms_templates", map[string]any{"sms_templates": templates}, apperrors.ErrFieldTranslations, 0, 0})
	templates = policy.DefaultSMSTemplates()
	parameters := map[string]string{}

	for index := range 9 {
		parameters[xfmt.Sprintf("parameter%d", index)] = "code"
	}

	templates["en"]["login"] = model.SMSTemplate{Parameters: parameters}
	cases = append(cases, fieldValidationCase{"sms-parameter-count", "sms_templates.en.login.parameters", map[string]any{"sms_templates": templates},
		apperrors.ErrFieldCollectionSize, 0, 8})
	return cases
}
