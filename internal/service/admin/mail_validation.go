package admin

import (
	"maps"
	"slices"
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n/content"
	"git.ghink.net/ghink/cerunite-core/internal/service/notify"
	"go.gh.ink/toolbox/data"
)

// validateMailTemplates 标识每个生成的验证电子邮件字段，同时不暴露其内容
func validateMailTemplates(templates map[string]model.MailTemplate, field string) error {
	if len(templates) == 0 || len(templates) > 50 {
		return apperrors.WithFieldRange(apperrors.ErrFieldCollectionSize, field, 1, 50)
	}

	for _, locale := range slices.Sorted(maps.Keys(templates)) {
		if locale == "" || content.Tag(locale) != locale {
			return apperrors.WithField(apperrors.ErrFieldTranslations, field)
		}

		if err := validateMailTemplate(templates[locale], strings.Join([]string{field, locale}, ".")); err != nil {
			return err
		}
	}

	return nil
}

// validateMailTemplate 检查字节边界、主题行安全性和验证占位符
func validateMailTemplate(template model.MailTemplate, field string) error {
	if len(template.Subject) < 1 || len(template.Subject) > 200 {
		return apperrors.WithFieldByteRange(apperrors.ErrFieldTextLength, data.StrConcat(field, ".subject"), 1, 200)
	}

	if strings.ContainsAny(template.Subject, "\r\n") {
		return apperrors.WithField(apperrors.ErrFieldText, data.StrConcat(field, ".subject"))
	}

	if len(template.Body) > 4000 {
		return apperrors.WithFieldByteRange(apperrors.ErrFieldTextLength, data.StrConcat(field, ".body"), 0, 4000)
	}

	hasHTML := strings.TrimSpace(template.HTML) != ""
	if (!hasHTML || strings.TrimSpace(template.Body) != "") && !strings.Contains(template.Body, "{{code}}") {
		return apperrors.WithField(apperrors.ErrFieldCodeRequired, data.StrConcat(field, ".body"))
	}

	// 分别检查主题和正文中的占位符，保留模板允许的变量
	for _, entry := range []struct{ name, value string }{{"subject", template.Subject}, {"body", template.Body}} {
		text := entry.value

		for _, variable := range []string{"{{brand}}", "{{code}}", "{{minutes}}", "{{purpose}}"} {
			text = strings.ReplaceAll(text, variable, "")
		}

		if strings.Contains(text, "{{") || strings.Contains(text, "}}") {
			return apperrors.WithField(apperrors.ErrTemplateVariableInvalid, strings.Join([]string{field, entry.name}, "."))
		}
	}

	htmlField := data.StrConcat(field, ".html")
	if len(template.HTML) > model.MaxMailHTMLBytes {
		return apperrors.WithFieldByteRange(apperrors.ErrFieldTextLength, htmlField, 0, model.MaxMailHTMLBytes)
	}
	if hasHTML {
		if !strings.Contains(template.HTML, "{{code}}") {
			return apperrors.WithField(apperrors.ErrFieldCodeRequired, htmlField)
		}
		if err := notify.ValidateCodeHTML(template.HTML); err != nil {
			return apperrors.WithField(err, htmlField)
		}
	}

	return nil
}
