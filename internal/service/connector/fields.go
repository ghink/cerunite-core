package connector

import (
	"slices"
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// validateFields 检查连接器字段类型、所需值以及密钥的分离方式
func validateFields(d Driver, values map[string]any, secrets map[string]string) error {
	publicKeys, secretKeys := map[string]bool{}, map[string]bool{}
	for _, field := range d.Fields {
		if strings.HasPrefix(field.Type, "secret") {
			secretKeys[field.Key] = true
			if err := validateSecretField(field, secrets[field.Key]); err != nil {
				return err
			}
		} else {
			publicKeys[field.Key] = true
			value, exists := values[field.Key]
			if err := validatePublicField(field, value, exists); err != nil {
				return err
			}
		}
	}

	// 复核提交的公开字段和密钥字段，拒绝未在驱动定义中声明的名称
	for key := range values {
		if !publicKeys[key] {
			return apperrors.ErrConnectorInvalid
		}
	}
	for key := range secrets {
		if !secretKeys[key] {
			return apperrors.ErrConnectorInvalid
		}
	}
	return nil
}

// validateSecretField 验证凭据的存在、长度以及允许的换行符
func validateSecretField(field Field, value string) error {
	if field.Required && value == "" || len(value) > 32768 || strings.ContainsRune(value, 0) {
		return apperrors.ErrConnectorInvalid
	}
	if field.Type == "secret" && strings.ContainsAny(value, "\r\n") {
		return apperrors.ErrConnectorInvalid
	}
	return nil
}

// validatePublicField 验证公共字段是否包含必需的值，并且该字段的类型已声明
func validatePublicField(field Field, value any, exists bool) error {
	if !exists {
		if field.Required {
			return apperrors.ErrConnectorInvalid
		}
		return nil
	}

	// 依据驱动声明的字段类型校验输入，避免将文本、布尔值和数值互相混用
	switch field.Type {
	case "number":
		n, ok := value.(float64)
		if !ok || n < 1 || n > 65535 || n != float64(int(n)) {
			return apperrors.ErrConnectorInvalid
		}
	case "boolean":
		if _, ok := value.(bool); !ok {
			return apperrors.ErrConnectorInvalid
		}
	case "events":
		return validateEventField(value)
	default:
		return validateTextField(field, value)
	}
	return nil
}

// validateEventField 验证事件订阅及其每个条目的大小是否与目录中的信息一致
func validateEventField(value any) error {
	events, ok := value.([]any)
	if !ok || len(events) < 1 || len(events) > 50 {
		return apperrors.ErrConnectorInvalid
	}
	for _, event := range events {
		name, ok := event.(string)
		if !ok {
			return apperrors.ErrConnectorInvalid
		}
		if !ValidEvent(name) {
			return apperrors.WithRejectedValue(apperrors.ErrWebhookEventUnsupported, "events", name)
		}
	}
	return nil
}

// validateTextField 验证一个公共字符串的长度、换行符以及选择选项
func validateTextField(field Field, value any) error {
	s, ok := value.(string)
	if !ok || len(s) > 32768 || strings.ContainsRune(s, 0) || field.Required && strings.TrimSpace(s) == "" {
		return apperrors.ErrConnectorInvalid
	}
	if field.Type != "multiline" && strings.ContainsAny(s, "\r\n") {
		return apperrors.ErrConnectorInvalid
	}
	if field.Type == "select" && !slices.Contains(field.Options, s) {
		return apperrors.ErrConnectorInvalid
	}
	return nil
}
