package policy

import (
	"maps"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n/content"
	"go.gh.ink/toolbox/data"
)

// ValidateSMSTemplates 标识无效的语言、目的和提供方模板字段
func ValidateSMSTemplates(templates map[string]map[string]model.SMSTemplate, field string) error {
	if len(templates) == 0 || len(templates) > 50 {
		return apperrors.WithFieldRange(apperrors.ErrFieldCollectionSize, field, 1, 50)
	}

	for _, locale := range slices.Sorted(maps.Keys(templates)) {
		if locale == "" || content.Tag(locale) != locale {
			return apperrors.WithField(apperrors.ErrFieldTranslations, field)
		}

		group := templates[locale]

		if len(group) != len(SMSPurposes) {
			return apperrors.WithFieldRange(apperrors.ErrFieldCollectionSize, strings.Join([]string{field, locale}, "."), len(SMSPurposes), len(SMSPurposes))
		}

		// 针对每种短信业务分别检查模板，错误路径保留语言和用途
		for _, purpose := range SMSPurposes {
			template, ok := group[purpose]

			if !ok {
				return apperrors.WithField(apperrors.ErrFieldRequired, strings.Join([]string{field, locale, purpose}, "."))
			}

			if err := validateSMSTemplate(template, purpose, strings.Join([]string{field, locale, purpose}, ".")); err != nil {
				return err
			}
		}
	}

	return nil
}

// validateSMSTemplate 验证提供方模板的身份、显示签名和参数契约
func validateSMSTemplate(template model.SMSTemplate, purpose, field string) error {
	if template.ID != "" && !smsID.MatchString(template.ID) {
		return apperrors.WithField(apperrors.ErrFieldChoice, data.StrConcat(field, ".template_id"))
	}

	if !utf8.ValidString(template.SignName) {
		return apperrors.WithField(apperrors.ErrFieldText, data.StrConcat(field, ".sign_name"))
	}

	if utf8.RuneCountInString(template.SignName) > 80 {
		return apperrors.WithFieldRange(apperrors.ErrFieldTextLength, data.StrConcat(field, ".sign_name"), 0, 80)
	}

	for _, character := range template.SignName {
		if unicode.IsControl(character) || unicode.Is(unicode.Cf, character) {
			return apperrors.WithField(apperrors.ErrFieldText, data.StrConcat(field, ".sign_name"))
		}
	}

	if err := validateSMSParameters(purpose, template.Parameters, data.StrConcat(field, ".parameters")); err != nil {
		return err
	}

	if !validSMSParameterOrder(purpose, template) {
		return apperrors.WithField(apperrors.ErrFieldParameterOrder, data.StrConcat(field, ".parameter_order"))
	}

	return nil
}

// validateSMSParameters 检查提供方参数名称以及所需的消息值绑定
func validateSMSParameters(purpose string, parameters map[string]string, field string) error {
	if len(parameters) > 8 {
		return apperrors.WithFieldRange(apperrors.ErrFieldCollectionSize, field, 0, 8)
	}

	hasCode := len(parameters) == 0

	for _, key := range slices.Sorted(maps.Keys(parameters)) {
		value := parameters[key]

		if !smsParameter.MatchString(key) {
			return apperrors.WithField(apperrors.ErrFieldParameterName, field)
		}

		allowed := value == "brand"

		// 按短信用途限制可用的模板变量，验证码类模板还必须引用验证码
		if purpose == "security" {
			allowed = allowed || value == "event" || value == "time" || value == "message"
		} else {
			allowed = allowed || value == "code" || value == "minutes"
		}

		if !allowed {
			return apperrors.WithField(apperrors.ErrFieldChoice, field)
		}

		hasCode = hasCode || value == "code"
	}

	if purpose != "security" && !hasCode {
		return apperrors.WithField(apperrors.ErrFieldCodeRequired, field)
	}

	return nil
}
