package apperrors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"slices"
	"strconv"
	"syscall"

	"github.com/lib/pq"
	"go.gh.ink/toolbox/xfmt"
)

// Diagnostic 收集供错误处理边界使用的诊断信息，限制大小并排除原始数据值
type Diagnostic struct {
	// Message 保存所属错误类别的稳定消息
	Message string `json:"error"`
	// Code 保存所属错误类别的稳定错误码
	Code string `json:"error_code,omitempty"`
	// Operations 列出错误链上记录的操作标识
	Operations []string `json:"operations,omitempty"`
	// ResourceIDs 列出错误链上记录的资源标识
	ResourceIDs []string `json:"resource_ids,omitempty"`
	// Causes 列出已识别的上游错误，省略原始错误文本
	Causes []CauseDetail `json:"causes,omitempty"`
}

// CauseDetail 描述上游错误，省略原始请求和诊断文本
type CauseDetail struct {
	// Type 记录上游错误的 Go 类型
	Type string `json:"type"`
	// Reason 记录已识别的错误原因，例如超时
	Reason string `json:"reason,omitempty"`
	// Operation 记录失败的系统或网络操作
	Operation string `json:"operation,omitempty"`
	// Code 保存数据库或系统错误码
	Code string `json:"code,omitempty"`
	// Table 记录错误所涉及的数据库表名
	Table string `json:"table,omitempty"`
	// Constraint 记录错误所涉及的数据库约束名
	Constraint string `json:"constraint,omitempty"`
}

// Describe 收集各层错误上下文，并限制对合并错误和循环错误链的遍历
func Describe(err error) Diagnostic {
	result := Diagnostic{}
	pending := []error{err}

	for visited := 0; len(pending) > 0 && visited < 64; visited++ {
		current := pending[len(pending)-1]
		pending = pending[:len(pending)-1]

		if current == nil {
			continue
		}

		result.collect(current)

		// 同时遍历单个原因和合并错误，限制展开数量，使诊断信息始终有界
		switch chain := current.(type) {
		case interface{ Unwrap() []error }:
			children := chain.Unwrap()
			for index := min(len(children), 16) - 1; index >= 0; index-- {
				pending = append(pending, children[index])
			}
		case interface{ Unwrap() error }:
			pending = append(pending, chain.Unwrap())
		}
	}

	if err != nil && result.Message == "" {
		result.Message, result.Code = ErrInternal.Error(), ErrInternal.Code()
	}

	return result
}

// collect 收集当前节点的信息，避免调用未知错误的 Error 方法
func (d *Diagnostic) collect(err error) {
	switch detail := err.(type) {
	case *Fault:
		if d.Message == "" {
			d.Message, d.Code = detail.message, detail.code
		}
	case *ContextError:
		d.Operations = appendIdentifier(d.Operations, detail.Operation)
		d.ResourceIDs = appendIdentifier(d.ResourceIDs, detail.ResourceID)
	case *CauseError:
		// 错误类别和原始原因由展开合并错误的步骤分别收集
	default:
		cause := describeCause(err)
		if !slices.Contains(d.Causes, cause) {
			d.Causes = append(d.Causes, cause)
		}
	}
}

// appendIdentifier 添加经校验的上下文标识并去重
func appendIdentifier(values []string, value string) []string {
	if value = identifier(value); value != "" && !slices.Contains(values, value) {
		return append(values, value)
	}

	return values
}

// describeCause 仅从已识别的基础设施错误中提取允许记录的字段
func describeCause(err error) CauseDetail {
	detail := CauseDetail{Type: fmt.Sprintf("%T", err)}

	switch cause := err.(type) {
	case *pq.Error:
		detail.Code = identifier(string(cause.Code))
		detail.Table, detail.Constraint = identifier(cause.Table), identifier(cause.Constraint)
	case syscall.Errno:
		detail.Code, detail.Reason = strconv.Itoa(int(cause)), cause.Error()
	case *os.PathError:
		detail.Operation = identifier(cause.Op)
	case *net.OpError:
		detail.Operation = identifier(cause.Op)
	case *url.Error:
		detail.Operation = identifier(cause.Op)
	case *json.SyntaxError:
		detail.Reason = xfmt.Sprintf("invalid JSON at byte %d", cause.Offset)
	}

	if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
		detail.Reason = "timeout"
	}

	// Describe 会单独访问子节点并限制遍历数量，此处只匹配当前节点
	matches := func(target error) bool { return errors.Is(err, target) }
	switch node := err.(type) {
	case interface{ Is(error) bool }:
		matches = node.Is
	case interface{ Unwrap() error }, interface{ Unwrap() []error }:
		return detail
	}

	switch {
	case matches(context.Canceled):
		detail.Reason = "cancelled"
	case matches(context.DeadlineExceeded):
		detail.Reason = "deadline exceeded"
	case matches(io.EOF):
		detail.Reason = "end of input"
	case matches(io.ErrUnexpectedEOF):
		detail.Reason = "interrupted input"
	}

	return detail
}
