package policy

import (
	"errors"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"go.gh.ink/toolbox/data"
)

// TestBreachRange 区分有效的记录、填充和不可用的结果
func TestBreachRange(t *testing.T) {
	hash, other := strings.Repeat("A", 35), strings.Repeat("B", 35)
	for _, tc := range []struct {
		body string
		want error
	}{
		{data.StrConcat(other, ":3\r\n", hash, ":00\r\n"), nil},
		{data.StrConcat(other, ":1\n", strings.ToLower(hash), ":3"), apperrors.ErrPasswordBreached},
		{"", apperrors.ErrPasswordBreachUnavailable},
		{"<html></html>", apperrors.ErrPasswordBreachUnavailable},
		{data.StrConcat(hash, ":text"), apperrors.ErrPasswordBreachUnavailable},
		{"BAD:3", apperrors.ErrPasswordBreachUnavailable},
		{data.StrConcat(hash, ":3\n", other, ":-1"), apperrors.ErrPasswordBreachUnavailable},
	} {
		if err := checkBreachRange([]byte(tc.body), hash); !errors.Is(err, tc.want) {
			t.Fatalf("unexpected range classification %v", err)
		}
	}
}
