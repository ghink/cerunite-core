package policy

import (
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model"
)

// TestApprovedSMSTemplateBoundaries 验证已批准的短信模板边界
func TestApprovedSMSTemplateBoundaries(t *testing.T) {
	if ValidateSMSTemplates(DefaultSMSTemplates(), "sms_templates") != nil {
		t.Fatal("gateway-default mappings rejected")
	}

	// 在接受完整的提供方模板之前，会先拒绝不完整或不安全的映射
	for _, mutate := range []func(map[string]map[string]model.SMSTemplate){

		func(v map[string]map[string]model.SMSTemplate) { v["fr"] = map[string]model.SMSTemplate{} },

		func(v map[string]map[string]model.SMSTemplate) { delete(v["en"], "contact") },

		func(v map[string]map[string]model.SMSTemplate) {
			v["en"]["login"] = model.SMSTemplate{ID: "https://provider/?secret=value"}
		},

		func(v map[string]map[string]model.SMSTemplate) {
			v["en"]["login"] = model.SMSTemplate{SignName: "brand\r\ninjected"}
		},

		func(v map[string]map[string]model.SMSTemplate) {
			v["en"]["login"] = model.SMSTemplate{Parameters: map[string]string{"code": "password"}}
		},

		func(v map[string]map[string]model.SMSTemplate) {
			v["en"]["login"] = model.SMSTemplate{Parameters: map[string]string{"brand": "brand"}}
		},

		func(v map[string]map[string]model.SMSTemplate) {
			v["en"]["security"] = model.SMSTemplate{Parameters: map[string]string{"code": "code"}}
		},
	} {
		v := DefaultSMSTemplates()
		mutate(v)
		if ValidateSMSTemplates(v, "sms_templates") == nil {
			t.Fatal("unsafe or incomplete provider mapping accepted")
		}
	}

	v := DefaultSMSTemplates()
	v["en"]["login"] = model.SMSTemplate{ID: "SMS_123", SignName: "Approved brand", Parameters: map[string]string{"verification": "code"}}
	if ValidateSMSTemplates(v, "sms_templates") != nil {
		t.Fatal("approved provider mapping rejected")
	}
}

// TestSMSParameterOrderMustCoverMappedParametersOnce 验证短信参数顺序必须包含已映射的参数一次
func TestSMSParameterOrderMustCoverMappedParametersOnce(t *testing.T) {
	for _, order := range [][]string{{"otp", "ttl"}, {"otp"}, {"otp", "otp"}, {"otp", "unknown"}} {
		templates := DefaultSMSTemplates()
		templates["en"]["login"] = model.SMSTemplate{Parameters: map[string]string{"otp": "code", "ttl": "minutes"}, ParameterOrder: order}
		if (ValidateSMSTemplates(templates, "sms_templates") == nil) != (len(order) == 2 && order[1] == "ttl") {
			t.Fatal("incorrect order validation", order)
		}
	}
}

// TestSMSAllowsAuthoredLanguages 验证短信允许使用的语言
func TestSMSAllowsAuthoredLanguages(t *testing.T) {
	templates := DefaultSMSTemplates()
	templates["ja"] = templates["en"]
	delete(templates, "en")
	if ValidateSMSTemplates(templates, "sms_templates") != nil {
		t.Fatal("rejected complete Japanese templates")
	}
	templates["ja_JP"] = templates["ja"]
	if ValidateSMSTemplates(templates, "sms_templates") == nil {
		t.Fatal("accepted malformed language tag")
	}
}
