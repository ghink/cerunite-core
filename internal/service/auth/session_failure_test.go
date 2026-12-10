package auth

import (
	"context"
	"errors"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	"github.com/lib/pq"
)

// TestSessionFailureClassification 验证会话错误保留原有类别及底层原因
func TestSessionFailureClassification(t *testing.T) {
	upstream := &pq.Error{Code: "08006", Message: "private database diagnostics"}

	for _, tc := range []struct {
		name  string
		cause error
		want  *apperrors.Fault
	}{
		{"invalid credentials", apperrors.ErrAuthenticationDenied, apperrors.ErrAuthenticationRequired},
		{"deleted account", apperrors.ErrRecordNotFound, apperrors.ErrAuthenticationRequired},
		{"database unavailable", upstream, apperrors.ErrInternal},
		{"cancelled request", context.Canceled, apperrors.ErrInternal},
		{"classified service failure", apperrors.ErrServiceUnavailable, apperrors.ErrServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := SessionFailure(apperrors.WithContext(tc.cause, "database.query"), apperrors.ErrAuthenticationRequired, "auth.test_session_failure_classification")

			if !errors.Is(err, tc.cause) || !errors.Is(err, tc.want) || err.Error() != tc.want.Error() {
				t.Fatal("classification changed the public message or lost a cause")
			}

			var typed *pq.Error

			if errors.Is(tc.cause, upstream) && (!errors.As(err, &typed) || typed != upstream) {
				t.Fatal("typed upstream error was lost")
			}
		})
	}

	if SessionFailure(nil, apperrors.ErrAuthenticationRequired, "auth.test_session_failure_classification") != nil {
		t.Fatal("nil error became a failure")
	}
}
