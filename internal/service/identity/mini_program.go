// Package identity 验证外部平台的身份，并管理它们的账号链接
package identity

import (
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// Subject 在其命名空间中识别一个已验证的平台身份
type Subject struct {
	// Platform 标识可信平台适配器
	Platform string
	// Namespace 将验证过的主体限制在其应用或平台账号的范围内
	Namespace string
	// Kind 标识平台主体格式
	Kind string
	// Value 包含已验证的平台主体
	Value string
}

// Validate 验证每个主体组件都被绑定，并且不包含控制分隔符
func (s Subject) Validate() error {
	for _, value := range []string{s.Platform, s.Namespace, s.Kind, s.Value} {
		if value == "" || len(value) > 512 || strings.ContainsAny(value, "\x00\r\n") {
			return apperrors.ErrPlatformInput
		}
	}

	return nil
}

// MiniProgramIdentity 包含某个平台应用的已验证主体
type MiniProgramIdentity struct {
	// AppSubject 包含已验证的应用身份
	AppSubject Subject
}
