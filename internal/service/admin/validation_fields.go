package admin

import (
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n/content"
)

// fieldNumber 验证一个包含数字的配置范围
func fieldNumber(field string, value, minimum, maximum int) error {
	if value < minimum || value > maximum {
		return apperrors.WithFieldRange(apperrors.ErrFieldNumberRange, field, minimum, maximum)
	}

	return nil
}

// fieldText 在诊断过程中验证文本字段，但不保留其内容
func fieldText(field, value string, minimum, maximum int) error {
	if !utf8.ValidString(value) {
		return apperrors.WithField(apperrors.ErrFieldText, field)
	}

	if utf8.RuneCountInString(value) < minimum || utf8.RuneCountInString(value) > maximum {
		return apperrors.WithFieldRange(apperrors.ErrFieldTextLength, field, minimum, maximum)
	}

	return nil
}

// fieldTranslations 在查找无效的作者翻译之前，先验证语言密钥
func fieldTranslations(field string, values content.Text, maximum int) error {
	if len(values) > 50 {
		return apperrors.WithFieldRange(apperrors.ErrFieldCollectionSize, field, 0, 50)
	}

	for _, tag := range slices.Sorted(maps.Keys(values)) {
		if tag == "" || content.Tag(tag) != tag {
			return apperrors.WithField(apperrors.ErrFieldTranslations, field)
		}
		if err := fieldText(strings.Join([]string{field, tag}, "."), values[tag], 0, maximum); err != nil {
			return err
		}
	}

	return nil
}
