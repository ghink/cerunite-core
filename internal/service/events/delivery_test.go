package events

import (
	"context"
	"errors"
	"io"
	"net/textproto"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// outcomeCase 描述一次失败或成功的尝试以及必须存储的其状态
type outcomeCase struct {
	name   string
	kind   string
	status int
	err    error
	state  string
}

// permanentOutcomes 表示无法更改的尝试列表
func permanentOutcomes() []outcomeCase {
	refused := apperrors.WithCause(apperrors.ErrMailDelivery, apperrors.WithCause(apperrors.ErrMailRejected, &textproto.Error{Code: 550}))
	unassigned := apperrors.WithCause(apperrors.ErrMailNotConfigured, apperrors.ErrConnectorNotConfigured)
	return []outcomeCase{
		{"invalid mail payload", "email", 0, apperrors.ErrMailJobInvalid, "failed"},
		{"unreadable mail payload", "email", 0, apperrors.WithCause(apperrors.ErrMailJobInvalid, io.ErrUnexpectedEOF), "failed"},
		{"invalid notice", "security", 0, apperrors.ErrSecurityNoticeInvalid, "failed"},
		{"invalid SMS payload", "sms", 0, apperrors.ErrSMSJobInvalid, "failed"},
		{"recipient refused permanently", "email", 0, refused, "failed"},
		{"sender disabled or unassigned", "security", 0, unassigned, "failed"},
		{"sender deleted", "email", 0, apperrors.WithCause(apperrors.ErrMailNotConfigured, apperrors.ErrConnectorNotFound), "failed"},
		{"webhook disabled", "webhook", 0, apperrors.ErrWebhookUnavailable, "failed"},
		{"webhook secret unusable", "webhook", 0, apperrors.ErrWebhookSigningSecretMissing, "failed"},
		{"unknown kind", "push", 0, apperrors.ErrDeliveryKindUnsupported, "failed"},
		{"SMS provider refusal", "sms", 400, apperrors.ErrSMSRejected, "failed"},
		{"SMS redirect", "security_sms", 302, apperrors.ErrSMSRejected, "failed"},
	}
}

// transientOutcomes 列出成功的结果以及值得重复的尝试
func transientOutcomes() []outcomeCase {
	storage := apperrors.WithCause(apperrors.ErrConnectorsUnavailable, io.ErrUnexpectedEOF)
	return []outcomeCase{
		{"accepted", "email", 0, nil, "delivered"},
		{"mail server busy", "email", 0, apperrors.WithCause(apperrors.ErrMailDelivery, &textproto.Error{Code: 451}), "pending"},
		{"mail login refused", "email", 0, apperrors.WithCause(apperrors.ErrMailDelivery, &textproto.Error{Code: 535}), "pending"},
		{"mail timeout", "email", 0, apperrors.WithCause(apperrors.ErrMailDelivery, context.DeadlineExceeded), "pending"},
		{"connector storage unavailable", "email", 0, storage, "pending"},
		{"SMS connector storage unavailable", "security_sms", 0, storage, "pending"},
		{"webhook refusal", "webhook", 400, apperrors.ErrWebhookRejected, "pending"},
		{"webhook server failure", "webhook", 503, apperrors.ErrWebhookRejected, "pending"},
		{"SMS throttled", "sms", 429, apperrors.ErrSMSRejected, "pending"},
		{"SMS gateway failure", "sms", 503, apperrors.ErrSMSRejected, "pending"},
		{"sender panic", "email", 0, apperrors.ErrBackgroundTaskPanic, "pending"},
	}
}

// TestOutcomeStateSeparatesPermanentFromTransientFailures 检查哪些失败的尝试会被重复进行
func TestOutcomeStateSeparatesPermanentFromTransientFailures(t *testing.T) {
	for _, test := range append(permanentOutcomes(), transientOutcomes()...) {
		if state := outcomeState(&job{Kind: test.kind, Attempts: 1}, test.status, test.err); state != test.state {
			t.Errorf("%s: first attempt stored %q instead of %q", test.name, state, test.state)
		}
		if test.err != nil && outcomeState(&job{Kind: test.kind, Attempts: attemptLimit}, test.status, test.err) != "failed" {
			t.Errorf("%s: last attempt was not stored as failed", test.name)
		}
	}
}

// TestSendRefusesUnknownKindsAndExhaustedJobs 默认情况下未选择发送方
func TestSendRefusesUnknownKindsAndExhaustedJobs(t *testing.T) {
	if _, err := send(context.Background(), &job{Kind: "push", Attempts: 1}); !errors.Is(err, apperrors.ErrDeliveryKindUnsupported) {
		t.Fatal("unknown kind was handed to a sender", err)
	}
	if _, err := send(context.Background(), &job{Kind: "", Attempts: 1}); !errors.Is(err, apperrors.ErrDeliveryKindUnsupported) {
		t.Fatal("empty kind was handed to a sender", err)
	}
	if _, err := send(context.Background(), &job{Kind: "webhook", Attempts: attemptLimit + 1}); !errors.Is(err, apperrors.ErrDeliveryAttemptLimit) {
		t.Fatal("exhausted job was sent again", err)
	}
}

// TestAttemptConvertsSenderPanicIntoFailure 验证一个陷入恐慌的发送方会返回一个带有诊断信息的机密失败
func TestAttemptConvertsSenderPanicIntoFailure(t *testing.T) {
	for _, value := range []any{"private panic text", io.ErrUnexpectedEOF} {
		status, diagnostics, err := attempt(context.Background(), &job{Kind: "email"}, func(context.Context, *job) (int, error) {
			panic(value)
		})
		if status != 0 || !errors.Is(err, apperrors.ErrBackgroundTaskPanic) || len(diagnostics) != 2 {
			t.Fatal("sender panic was not converted into a failed attempt", status, err)
		}
		if cause, ok := value.(error); ok && !errors.Is(err, cause) {
			t.Fatal("sender panic lost its cause")
		}
		if deliveryResult(err, status) != "internal" {
			t.Fatal("sender panic was stored under a misleading result")
		}
	}

	status, diagnostics, err := attempt(context.Background(), &job{Kind: "email"}, func(context.Context, *job) (int, error) {
		return 204, nil
	})
	if status != 204 || err != nil || diagnostics != nil {
		t.Fatal("successful attempt was altered", status, err)
	}
}
