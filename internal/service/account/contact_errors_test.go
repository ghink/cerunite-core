package account

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httpfault"

	"github.com/lib/pq"
	"github.com/lib/pq/pqerror"
)

// TestContactConflictClassification 仅保留与特定业务错误匹配的独特冲突信息作为私有业务错误
func TestContactConflictClassification(t *testing.T) {
	for _, test := range []struct {
		column, constraint, code string
		conflict                 bool
	}{
		{"email", "users_email_key", "23505", true},
		{"phone", "users_phone_key", "23505", true},
		{"email", "users_phone_key", "23505", false},
		{"phone", "users_email_key", "23505", false},
		{"email", "users_uid_key", "23505", false},
		{"email", "users_email_key", "08006", false},
	} {
		t.Run(strings.Join([]string{test.column, test.constraint, test.code}, "/"), func(t *testing.T) {
			cause := &pq.Error{Code: pqerror.Code(test.code), Constraint: test.constraint, Table: "users",
				Message: "private-contact@example.test", Detail: "submitted-code=123456"}
			err := contactUpdateFailure(apperrors.WithContext(cause, "database.update"), test.column, "account12345")
			var retained *pq.Error
			status, _, known := httpfault.Classify(err)
			want := 500

			if test.conflict {
				want = 409
			}

			if !known || status != want || errors.Is(err, apperrors.ErrContactInUse) != test.conflict ||
				!errors.As(err, &retained) || retained != cause {
				t.Fatal("contact update lost its category or database cause")
			}

			diagnostic, encodeErr := json.Marshal(apperrors.Describe(err))

			if encodeErr != nil || strings.Contains(string(diagnostic), "private-contact") || strings.Contains(string(diagnostic), "123456") ||
				!strings.Contains(string(diagnostic), "account.contact.update") || !strings.Contains(string(diagnostic), "account12345") {
				t.Fatal("contact diagnostics lost safe context or disclosed private database values")
			}
		})
	}
}
