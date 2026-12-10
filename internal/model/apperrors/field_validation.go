package apperrors

import (
	"errors"

	"go.gh.ink/toolbox/data"
)

// ErrFieldRequired 标识缺失的必填配置值
var ErrFieldRequired = newFault("field_required", KindInvalid, "required configuration value is missing")

// ErrFieldChoice 标识一个不在支持词汇表中的配置选项
var ErrFieldChoice = newFault("field_choice", KindInvalid, "configuration value is not a supported option")

// ErrFieldTextLength 将文本限制在允许的长度内
var ErrFieldTextLength = newFault("field_text_length", KindInvalid, "configuration text length is outside the permitted range")

// ErrFieldNumberRange 将数值配置值检测为超出允许范围
var ErrFieldNumberRange = newFault("field_number_range", KindInvalid, "configuration number is outside the permitted range")

// ErrFieldCollectionSize 在允许的条目数量之外识别一个集合
var ErrFieldCollectionSize = newFault("field_collection_size", KindInvalid, "configuration collection size is outside the permitted range")

// ErrFieldAddress 在允许的 URL 策略之外识别一个位置
var ErrFieldAddress = newFault("field_address", KindInvalid, "configuration address does not match the permitted url format")

// ErrFieldDuplicate 标识配置集中重复的条目
var ErrFieldDuplicate = newFault("field_duplicate", KindInvalid, "configuration collection contains duplicate values")

// ErrFieldText 标识格式错误或禁止的配置文本
var ErrFieldText = newFault("field_text", KindInvalid, "configuration text contains invalid or prohibited characters")

// ErrFieldTranslations 标识无效的语言标签或翻译文本
var ErrFieldTranslations = newFault("field_translations", KindInvalid, "configuration translations contain unsupported languages or invalid text")

// ErrFieldIncompatible 与应用类别不兼容的选项
var ErrFieldIncompatible = newFault("field_incompatible", KindInvalid, "configuration value is incompatible with the application type")

// ErrFieldCallbackOrigin 标识一个没有已注册回调来源的前端通道端点
var ErrFieldCallbackOrigin = newFault("field_callback_origin", KindInvalid, "notification address must match a registered callback origin")

// ErrFieldNotificationRequired 在没有端点的情况下，识别会话通知设置
var ErrFieldNotificationRequired = newFault("field_notification_required", KindInvalid, "session notification requires a notification address")

// ErrFieldNotificationQuery 标识一个格式错误或保留的前通道查询参数
var ErrFieldNotificationQuery = newFault("field_notification_query", KindInvalid, "notification address contains malformed or reserved query parameters")

// ErrFieldOpenIDRequired 定义一个没有强制身份作用域的应用作用域集合
var ErrFieldOpenIDRequired = newFault("field_open_id_required", KindInvalid, "application scopes must include openid")

// FieldValidationError 标识一个模式字段和可选的边界，同时保留其被拒绝的值
type FieldValidationError struct {
	// Field 标识验证失败的模式字段
	Field string
	// Minimum 当失败的规则具有数字界限时，给出包含性最小值
	Minimum *int
	// Maximum 当失败的规则具有数字界限时，给出包含性最大值
	Maximum *int
	// Unit 判断边界是计数数字、字符、字节还是集合项
	Unit  string
	cause error
}

// Error 返回稳定的验证失败信息
func (e *FieldValidationError) Error() string { return e.cause.Error() }

// Unwrap 保留原有类别和结构化上下文
func (e *FieldValidationError) Unwrap() error { return e.cause }

// WithField 在错误中标明已知的模式字段，省略用户提交的值
func WithField(err error, field string) error {
	if err == nil || field == "" || identifier(field) != field {
		return err
	}

	return &FieldValidationError{Field: field, cause: WithContext(err, data.StrConcat("validation.", field))}
}

// WithFieldRange 记录失败的模式规则的包含限制
func WithFieldRange(err error, field string, minimum, maximum int) error {
	if err == nil || field == "" || identifier(field) != field {
		return err
	}

	wrapped := WithField(err, field)

	if detail, ok := wrapped.(*FieldValidationError); ok && minimum <= maximum {
		detail.Minimum, detail.Maximum = &minimum, &maximum
		detail.Unit = "number"

		if errors.Is(err, ErrFieldTextLength) {
			detail.Unit = "characters"
		} else if errors.Is(err, ErrFieldCollectionSize) {
			detail.Unit = "items"
		}
	}

	return wrapped
}

// WithFieldByteRange 说明文本长度上限按编码后的字节数计算
func WithFieldByteRange(err error, field string, minimum, maximum int) error {
	if err == nil || field == "" || identifier(field) != field {
		return err
	}

	wrapped := WithFieldRange(err, field, minimum, maximum)

	if detail, ok := wrapped.(*FieldValidationError); ok && detail.Minimum != nil {
		detail.Unit = "bytes"
	}

	return wrapped
}
