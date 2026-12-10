package admin

import (
	"encoding/json"
	"errors"
	"os"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/protocol/cimd"
	"git.ghink.net/ghink/cerunite-core/internal/protocol/redirect"
	"go.gh.ink/toolbox/data"
)

// TestLogoutCallbackQueryRegistration 保留返回的状态并维持常规固定参数
func TestLogoutCallbackQueryRegistration(t *testing.T) {
	const field = "post_logout_redirect_uris"
	const base = "https://app.example.test/logout"
	for _, query := range []string{"?state=", "?tenant=one&%73tate=fixed", "?tenant=%zz"} {
		err := validateClientURLs(field, []string{data.StrConcat(base, query)}, false, false, false)
		var details *apperrors.FieldValidationError
		if !errors.Is(err, apperrors.ErrFieldAddress) || !errors.As(err, &details) || details.Field != field {
			t.Fatal("invalid logout query lost its field error", query, err)
		}
	}
	if err := validateClientURLs(field, []string{data.StrConcat(base, "?tenant=one&view=home")}, false, false, false); err != nil {
		t.Fatal("ordinary logout parameters were rejected", err)
	}
}

// TestCallbackQueryContract 检查手动和动态注册以及已存储的回调
func TestCallbackQueryContract(t *testing.T) {
	raw, err := os.ReadFile("../../handler/testdata/callback-queries.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Query string
		Valid bool
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, sample := range cases {
		address := data.StrConcat("https://app.example.test/callback", sample.Query)
		registered := []string{address}
		manual := validateClientURLs("redirect_uris", registered, true, false, false)
		if (manual == nil) != sample.Valid || (cimd.Redirect(address) == nil) != sample.Valid ||
			redirect.Matches(registered, address, false) != sample.Valid || cimd.MatchesRedirect(registered, address) != sample.Valid {
			t.Errorf("callback query mismatch for %q", sample.Query)
		}
	}
}
