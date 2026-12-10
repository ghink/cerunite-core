package policy

import (
	"regexp"

	"git.ghink.net/ghink/cerunite-core/internal/model"
)

// SMSPurposes 列出支持的短信验证和安全消息用途
var SMSPurposes = []string{"register", "login", "reset", "contact", "security"}

// DefaultSMSTemplates 返回默认的验证和安全短信模板
func DefaultSMSTemplates() map[string]map[string]model.SMSTemplate {
	result := map[string]map[string]model.SMSTemplate{}
	for _, locale := range []string{"zh-CN", "en"} {
		result[locale] = map[string]model.SMSTemplate{}
		for _, purpose := range SMSPurposes {
			result[locale][purpose] = model.SMSTemplate{Parameters: map[string]string{}}
		}
	}
	return result
}

// smsID 匹配支持的提供方模板标识符
var smsID = regexp.MustCompile(`^[A-Za-z0-9_.:/-]{1,128}$`)

// smsParameter 匹配命名模板参数标识符
var smsParameter = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,31}$`)

// validSMSParameterOrder 验证位置参数是否包含每个配置的键一次
func validSMSParameterOrder(purpose string, template model.SMSTemplate) bool {
	if len(template.ParameterOrder) == 0 {
		return true
	}
	keys := template.Parameters
	if len(keys) == 0 {
		keys = map[string]string{"code": "code", "minutes": "minutes", "brand": "brand"}
		if purpose == "security" {
			keys = map[string]string{"event": "event", "time": "time", "message": "message", "brand": "brand"}
		}
	}

	// 提供顺序列表时，它的每一项都应对应一个模板参数
	if len(template.ParameterOrder) != len(keys) {
		return false
	}
	seen := map[string]bool{}
	for _, key := range template.ParameterOrder {
		if _, ok := keys[key]; !ok || seen[key] {
			return false
		}
		seen[key] = true
	}
	return true
}
