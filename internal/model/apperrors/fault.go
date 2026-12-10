package apperrors

import "errors"

// Kind 独立于任何传输层对故障进行分类
type Kind uint8

const (
	// KindInvalid 要求调用者必须纠正输入
	KindInvalid Kind = iota + 1
	// KindUnauthenticated 标识缺失或过期的身份验证信息
	KindUnauthenticated
	// KindForbidden 在没有必要权限的情况下识别经过认证的调用者
	KindForbidden
	// KindNotFound 标识缺失的资源
	KindNotFound
	// KindConflict 标识与当前状态冲突的请求
	KindConflict
	// KindTooLarge 标识超过大小限制的请求
	KindTooLarge
	// KindUnsupportedMedia 标识不支持的请求内容类型
	KindUnsupportedMedia
	// KindRateLimited 标识一个调用者，该调用者稍后需要重试
	KindRateLimited
	// KindInternal 标识一个故障，其详细信息不公开
	KindInternal
	// KindUpstream 标识被拒绝或失败的上游交换
	KindUpstream
	// KindUnavailable 标识一个暂时无法使用的依赖项
	KindUnavailable
	// KindMethodNotAllowed 确认端点不接受的请求方法
	KindMethodNotAllowed
)

// kindNames 列出每种失败类型的稳定名称
var kindNames = map[Kind]string{
	KindInvalid: "invalid", KindUnauthenticated: "unauthenticated", KindForbidden: "forbidden", KindNotFound: "not_found",
	KindConflict: "conflict", KindTooLarge: "too_large", KindUnsupportedMedia: "unsupported_media",
	KindRateLimited: "rate_limited", KindInternal: "internal", KindUpstream: "upstream", KindUnavailable: "unavailable",
	KindMethodNotAllowed: "method_not_allowed",
}

// String 返回失败类型的稳定名称
func (k Kind) String() string {
	if name, known := kindNames[k]; known {
		return name
	}

	return "unknown"
}

// Fault 通过稳定的代码、类型和稳定的消息来识别应用程序故障
type Fault struct {
	code    string
	kind    Kind
	message string
}

// registered 按声明顺序列出所有声明的错误
var registered []*Fault

// newFault 声明一个错误并将其记录在目录中
func newFault(code string, kind Kind, message string) *Fault {
	fault := &Fault{code: code, kind: kind, message: message}
	registered = append(registered, fault)
	return fault
}

// Error 返回稳定的失败信息
func (f *Fault) Error() string { return f.message }

// Code 返回故障的稳定机器可读标识符
func (f *Fault) Code() string { return f.code }

// Kind 返回与传输层无关的故障分类
func (f *Fault) Kind() Kind { return f.kind }

// Public 是否可以将失败情况告知调用者
func (f *Fault) Public() bool { return f.kind != KindInternal }

// Faults 返回声明中的故障列表副本
func Faults() []*Fault { return append([]*Fault(nil), registered...) }

// Resolve 返回用于分类错误链的故障信息
func Resolve(err error) (*Fault, bool) {

	if fault, ok := errors.AsType[*Fault](err); ok {
		return fault, true
	}

	return nil, false
}

// Known 报告错误链是否包含应用错误
func Known(err error) bool {
	_, known := Resolve(err)
	return known
}

// ServerFailure 报告错误链是归类为内部故障还是依赖故障
func ServerFailure(err error) bool {
	fault, known := Resolve(err)
	return known && (fault.kind == KindInternal || fault.kind == KindUpstream || fault.kind == KindUnavailable)
}

// ClientFailure 报告错误链是否被归类为调用者可以处理的失败
func ClientFailure(err error) bool {
	return Known(err) && !ServerFailure(err)
}

// Rejected 将未通过的检查标记为指定的错误，除非该失败是内部或依赖项失败
func Rejected(fault *Fault, err error) error {
	if err == nil {
		return nil
	}

	if ServerFailure(err) {
		return err
	}

	return WithCause(fault, err)
}
