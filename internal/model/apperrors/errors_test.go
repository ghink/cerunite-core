package apperrors

import (
	"errors"
	"io"
	"testing"
)

// TestErrorChain 验证哨兵匹配和上下文遍历
func TestErrorChain(t *testing.T) {
	original := WithContext(ErrPlatformInput, "mini.exchange")
	wrapped := WithResourceID(original, "cu_123")

	if !errors.Is(wrapped, ErrPlatformInput) || errors.Is(wrapped, ErrPlatformSignature) {
		t.Fatal("sentinel identity lost")
	}

	// 每个包装器都保留自己的结构化上下文，以便访问
	var detail *ContextError

	if !errors.As(wrapped, &detail) || detail.ResourceID != "cu_123" {
		t.Fatal("resource context lost")
	}

	if !errors.As(errors.Unwrap(wrapped), &detail) || detail.Operation != "mini.exchange" {
		t.Fatal("operation context lost")
	}

	// 公共分类和信息仅来自哨兵错误
	status, message, ok := classify(wrapped)

	if !ok || status != KindInvalid || message != ErrPlatformInput.Error() {
		t.Fatal("classification lost")
	}

	if wrapped.Error() != ErrPlatformInput.Error() {
		t.Fatal("context leaked into error message")
	}

	if WithContext(nil, "read") != nil || WithResourceID(nil, "id") != nil {
		t.Fatal("nil error wrapped")
	}
}

// TestMaintenanceErrorChain 检查结构化服务故障以及类型化的上游错误原因
func TestMaintenanceErrorChain(t *testing.T) {
	for _, fault := range []*Fault{ErrOIDCFamilyRevocationUnavailable, ErrMaintenanceUnavailable} {
		err := WithResourceID(WithContext(WithCause(fault, io.ErrUnexpectedEOF), "maintenance.retention"), "oidc_refresh")
		var detail *ContextError
		if !errors.Is(err, fault) || !errors.Is(err, io.ErrUnexpectedEOF) || !errors.As(err, &detail) || detail.ResourceID != "oidc_refresh" {
			t.Fatal("maintenance error chain lost")
		}
		if status, _, known := classify(err); !known || status != KindUnavailable {
			t.Fatal("maintenance failure did not retain its service status")
		}
	}
}

// TestContextValidation 验证是否拒绝了无限制或敏感上下文
func TestContextValidation(t *testing.T) {
	var detail *ContextError
	errors.As(WithContext(ErrPlatformInput, "token=private\n"), &detail)
	if detail.Operation != "" {
		t.Fatal("unstructured context retained")
	}
	if _, _, ok := classify(errors.New("external failure")); ok {
		t.Fatal("unknown failure classified")
	}
}

// TestUpstreamCause 验证分类而不丢失上游身份
func TestUpstreamCause(t *testing.T) {
	cause := &ContextError{cause: ErrPlatformInput, Operation: "external"}
	err := WithContext(WithCause(ErrPolicyUnavailable, cause), "policy.read")
	if !errors.Is(err, ErrPolicyUnavailable) || !errors.Is(err, ErrPlatformInput) {
		t.Fatal("upstream identity lost")
	}
	var upstream *CauseError
	if !errors.As(err, &upstream) || err.Error() != ErrPolicyUnavailable.Error() {
		t.Fatal("classification or sanitisation lost")
	}
	status, _, found := classify(err)
	if !found || status != KindUnavailable {
		t.Fatal("upstream changed the application classification")
	}
	if WithCause(ErrPolicyUnavailable, nil) != nil {
		t.Fatal("successful operation became an error")
	}
}

// TestMessageErrorChain 保留分类和结构化投递上下文
func TestMessageErrorChain(t *testing.T) {
	for _, sentinel := range []error{ErrMessageRoutesInvalid, ErrMessageConnectorReferenced} {
		wrapped := WithResourceID(WithContext(sentinel, "message.delivery"), "cu_123")
		var context *ContextError
		if !errors.Is(wrapped, sentinel) || !errors.As(wrapped, &context) || context.ResourceID != "cu_123" {
			t.Fatal("message error context lost")
		}
		if _, _, known := classify(wrapped); !known {
			t.Fatal("message error classification lost")
		}
	}
}

// TestReauthenticationSentinels 验证联系确认失败的情况是否仍然保留着它们的身份和状态，通过上下文来进行判断
func TestReauthenticationSentinels(t *testing.T) {
	for _, tc := range []struct {
		fault  error
		other  error
		status Kind
	}{
		{ErrContactReauthenticationRequired, ErrContactReauthenticationUnavailable, KindForbidden},
		{ErrContactReauthenticationUnavailable, ErrContactReauthenticationRequired, KindInvalid},
	} {
		wrapped := WithResourceID(WithContext(tc.fault, "auth.reauthenticate"), "account")

		if !errors.Is(wrapped, tc.fault) || errors.Is(wrapped, tc.other) {
			t.Fatal("reauthentication sentinel identity lost")
		}

		var fault *Fault

		if !errors.As(wrapped, &fault) || fault != tc.fault {
			t.Fatal("reauthentication sentinel type lost")
		}

		if status, message, ok := classify(wrapped); !ok || status != tc.status || message != tc.fault.Error() {
			t.Fatal("reauthentication classification lost")
		}
	}
}
