package events

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/textproto"
	"slices"

	"git.ghink.net/ghink/cerunite-core/internal/infra/logger"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	"github.com/lib/pq"
	"go.uber.org/zap"
)

// deliveryFailure 选择一个受限制的故障类别，同时不暴露上游文本
func deliveryFailure(err error) string {
	if err == nil {
		return "accepted"
	}
	var storage *pq.Error
	if errors.Is(err, apperrors.ErrBackgroundTaskPanic) || errors.Is(err, apperrors.ErrConnectorsUnavailable) || errors.As(err, &storage) {
		return "internal"
	}
	if category := transportFailure(err); category != "" {
		return category
	}

	// 根据远程方的拒绝分类以及不可使用的排队内容
	if _, ok := errors.AsType[*textproto.Error](err); ok {
		return "smtp_rejected"
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "connect"
	}
	if errors.Is(err, apperrors.ErrSMSNotRetryable) {
		return "provider_rejected"
	}
	for _, fault := range payloadFaults {
		if errors.Is(err, fault) {
			return "invalid_payload"
		}
	}

	// 将存储问题与意外失败问题区分开来，与已识别的拒绝情况分开处理
	if !apperrors.Known(err) {
		return "internal"
	}
	return "rejected"
}

// payloadFaults 列出由作业排队内容引起的失败
var payloadFaults = []*apperrors.Fault{
	apperrors.ErrMailJobInvalid, apperrors.ErrSMSJobInvalid, apperrors.ErrSecurityNoticeInvalid, apperrors.ErrMailAddressInvalid,
	apperrors.ErrDeliveryKindUnsupported,
}

// transportFailure 选择取消、地址、解决方案、加密或连接失败的类型
func transportFailure(err error) string {
	// 单独处理取消和超时，使调用方可以辨认请求结束的原因
	if errors.Is(err, context.Canceled) {
		return "cancelled"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	if errors.Is(err, apperrors.ErrDeliveryAddress) {
		return "address_blocked"
	}
	var dns *net.DNSError
	if errors.Is(err, apperrors.ErrDeliveryResolution) || errors.As(err, &dns) {
		return "dns"
	}

	var certificate *tls.CertificateVerificationError
	var authority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var record tls.RecordHeaderError
	if errors.As(err, &certificate) || errors.As(err, &authority) || errors.As(err, &hostname) || errors.As(err, &record) {
		return "tls"
	}

	if transport, ok := errors.AsType[net.Error](err); ok {
		if transport.Timeout() {
			return "timeout"
		}
		return "connect"
	}
	return ""
}

// deliveryResult 从传输层和 HTTP 状态中选择一个持久化后的结果
func deliveryResult(err error, status int) string {
	if err == nil {
		return "accepted"
	}
	if status == 408 {
		return "timeout"
	}
	if status == 429 {
		return "rate_limited"
	}
	if status >= 500 && status < 600 {
		return "http_5xx"
	}
	if status >= 400 && status < 500 {
		return "http_4xx"
	}
	if status >= 300 && status < 400 {
		return "http_3xx"
	}
	return deliveryFailure(err)
}

// logDeliveryFailure 记录一次投递失败的清理结果
func logDeliveryFailure(j *job, state string, status int, err error, extra ...zap.Field) {
	kind := j.Kind
	if !slices.Contains(messageKinds, kind) && !slices.Contains(webhookKinds, kind) {
		kind = "unknown"
	}
	if status < 100 || status > 599 {
		status = 0
	}

	fields := append(logger.FailureFields(apperrors.WithContext(err, "delivery.send")),
		zap.Int64("job_id", j.ID),
		zap.String("kind", kind),
		zap.Int("attempt", j.Attempts),
		zap.String("state", state),
		zap.Int("status", status),
		zap.String("failure", deliveryResult(err, status)),
	)
	logger.L.Warn("notification delivery failed", append(fields, extra...)...)
}
