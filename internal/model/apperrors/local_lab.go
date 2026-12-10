//go:build locallab

package apperrors

// ErrLocalLabConfiguration 标识一个无效的独立实验室配置
var ErrLocalLabConfiguration = newFault("local_lab_configuration", KindInternal, "invalid local integration lab configuration")
