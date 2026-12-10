// Package httpfault 在协议边界将应用失败类型映射到 HTTP 状态码
package httpfault

import (
	"net/http"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// statuses 将每种失败类型映射到其对应的 HTTP 状态码
var statuses = map[apperrors.Kind]int{
	apperrors.KindInvalid:          http.StatusBadRequest,
	apperrors.KindUnauthenticated:  http.StatusUnauthorized,
	apperrors.KindForbidden:        http.StatusForbidden,
	apperrors.KindNotFound:         http.StatusNotFound,
	apperrors.KindConflict:         http.StatusConflict,
	apperrors.KindTooLarge:         http.StatusRequestEntityTooLarge,
	apperrors.KindUnsupportedMedia: http.StatusUnsupportedMediaType,
	apperrors.KindRateLimited:      http.StatusTooManyRequests,
	apperrors.KindInternal:         http.StatusInternalServerError,
	apperrors.KindUpstream:         http.StatusBadGateway,
	apperrors.KindUnavailable:      http.StatusServiceUnavailable,
	apperrors.KindMethodNotAllowed: http.StatusMethodNotAllowed,
}

// Status 返回失败类型的 HTTP 状态码
func Status(kind apperrors.Kind) int {
	if status, known := statuses[kind]; known {
		return status
	}

	return http.StatusInternalServerError
}

// Classify 返回分类错误链的 HTTP 状态和稳定消息
func Classify(err error) (int, string, bool) {
	fault, known := apperrors.Resolve(err)

	if !known {
		return 0, "", false
	}

	return Status(fault.Kind()), fault.Error(), true
}
