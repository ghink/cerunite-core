package apperrors

// ErrFieldJSON 标识出一个不是有效 UTF-8 JSON 对象的配置主体
var ErrFieldJSON = newFault("field_json", KindInvalid, "configuration must be a valid json object")

// ErrFieldType 使用错误模式类型来标识一个值
var ErrFieldType = newFault("field_type", KindInvalid, "configuration value has the wrong type")

// ErrFieldUnknown 标识了一个不支持的属性，但没有反映其提供的名称
var ErrFieldUnknown = newFault("field_unknown", KindInvalid, "configuration contains an unsupported field")
