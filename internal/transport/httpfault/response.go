package httpfault

import (
	"errors"
	"net/http"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/xfmt"
)

// InternalCode 标识一个 HTTP 失败，其详细信息是私有的
const InternalCode = "internal_error"

// Response 描述 HTTP 失败的公共分类
type Response struct {
	// Status 为失败的操作指定 HTTP 状态
	Status int
	// Code 标识稳定的公共故障代码
	Code string
	// Fallback 当翻译不可用时，会保留一个框架错误信息
	Fallback string
	// Fault 为需要此功能的调用者保留已识别的应用分类
	Fault *apperrors.Fault
}

// Describe 解析错误链的公共 HTTP 状态和响应代码
func Describe(err error) Response {
	if fault, known := apperrors.Resolve(err); known {
		code := InternalCode
		if fault.Public() {
			code = fault.Code()
		}
		return Response{Status: Status(fault.Kind()), Code: code, Fault: fault}
	}

	var protocol *fiber.Error
	if errors.As(err, &protocol) && protocol != nil {
		return Response{Status: protocol.Code, Code: xfmt.Sprintf("http_%d", protocol.Code), Fallback: protocol.Message}
	}
	return Response{Status: http.StatusInternalServerError, Code: InternalCode}
}
