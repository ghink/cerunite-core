package httpfault

import (
	"errors"
	"io"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// TestEveryKindHasOneStatus 验证每种失败类型并映射到相应的 HTTP 状态码
func TestEveryKindHasOneStatus(t *testing.T) {
	seen := map[int]apperrors.Kind{}

	for kind := apperrors.KindInvalid; kind <= apperrors.KindMethodNotAllowed; kind++ {
		status := Status(kind)

		if status < 400 || status > 599 {
			t.Fatalf("kind %d maps to status %d", kind, status)
		}

		if other, repeated := seen[status]; repeated {
			t.Fatalf("kinds %d and %d share status %d", other, kind, status)
		}

		seen[status] = kind
	}

	if Status(0) != 500 || Status(apperrors.KindMethodNotAllowed+1) != 500 {
		t.Fatal("unknown kind did not map to an internal failure")
	}
}

// TestClassifyFollowsTheErrorChain 验证从错误链中可找到原状态，无法识别的外部错误保持未分类
func TestClassifyFollowsTheErrorChain(t *testing.T) {
	for _, tc := range []struct {
		fault  *apperrors.Fault
		status int
	}{
		{apperrors.ErrRequestInvalid, 400},
		{apperrors.ErrAuthenticationRequired, 401},
		{apperrors.ErrAccessForbidden, 403},
		{apperrors.ErrUserNotFound, 404},
		{apperrors.ErrSettingsChanged, 409},
		{apperrors.ErrRequestTooLarge, 413},
		{apperrors.ErrRequestRateLimited, 429},
		{apperrors.ErrInternal, 500},
		{apperrors.ErrAvatarStorageTransfer, 502},
		{apperrors.ErrPolicyUnavailable, 503},
	} {
		wrapped := apperrors.WithContext(apperrors.WithCause(tc.fault, io.ErrUnexpectedEOF), "test.classify")
		status, message, known := Classify(errors.Join(io.EOF, wrapped))

		if !known || status != tc.status || message != tc.fault.Error() {
			t.Fatalf("fault %s classified as %d %q", tc.fault.Code(), status, message)
		}
	}

	if status, message, known := Classify(io.EOF); known || status != 0 || message != "" {
		t.Fatal("foreign error was classified")
	}
}
