package apperrors

import (
	"strings"
)

// ErrConnectorPolicyReferenced 根据密码策略识别一个所需的连接器
var ErrConnectorPolicyReferenced = newFault("connector_policy_referenced", KindConflict, "connector required by password policy")

// ConnectorDependencyError 标识保留连接器的配置
type ConnectorDependencyError struct {
	// Source 标识实例设置或应用程序
	Source string
	// ResourceID 标识设置文档或应用程序
	ResourceID string
	// Field 标识引用策略字段或消息路由
	Field string
	cause error
}

// Error 返回稳定的公共失败信息
func (e *ConnectorDependencyError) Error() string { return e.cause.Error() }

// Unwrap 保留依赖哨兵和结构化诊断上下文
func (e *ConnectorDependencyError) Unwrap() error { return e.cause }

// WithConnectorDependency 在依赖失败时添加有界配置引用
func WithConnectorDependency(fault *Fault, source, resourceID, field string) error {
	return &ConnectorDependencyError{
		Source: identifier(source), ResourceID: resourceIdentifier(resourceID), Field: identifier(field),
		cause: WithResourceID(WithContext(fault, strings.Join([]string{source, field}, ".")), resourceID),
	}
}
