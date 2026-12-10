package apperrors

// ErrFieldCodeRequired 定义一个省略了验证代码的验证模板
var ErrFieldCodeRequired = newFault("field_code_required", KindInvalid, "verification template must include the verification code")

// ErrFieldParameterOrder 标识不完整或重复的位置参数映射
var ErrFieldParameterOrder = newFault("field_parameter_order", KindInvalid, "template parameter order must include every mapped parameter exactly once")

// ErrFieldParameterName 在支持的语法之外识别模板参数名称
var ErrFieldParameterName = newFault("field_parameter_name", KindInvalid, "template parameter names must use supported identifier characters")

// ErrFieldSenderUnavailable 标识缺失、禁用或不兼容的投递连接器
var ErrFieldSenderUnavailable = newFault("field_sender_unavailable", KindInvalid, "choose an enabled connector for the required delivery channel")
