package policy

import (
	"context"
	"errors"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// TestProfileErrorCategories 验证无效个人资料字段的稳定分类
func TestProfileErrorCategories(t *testing.T) {
	cases := []struct {
		raw  string
		want error
	}{
		{`[]`, apperrors.ErrProfileObject},
		{`{"unknown":"x"}`, apperrors.ErrProfileField},
		{`{"address":true}`, apperrors.ErrProfileAddress},
		{`{"address":{"country":4}}`, apperrors.ErrProfileAddressField},
		{`{"nickname":4}`, apperrors.ErrProfileText},
		{`{"website":"http://example.test"}`, apperrors.ErrProfileURL},
		{`{"birthdate":"2026-02-30"}`, apperrors.ErrProfileBirthdate},
		{`{"zoneinfo":"missing/zone"}`, apperrors.ErrProfileTimezone},
		{`{"locale":"bad_tag!"}`, apperrors.ErrProfileLocale},
	}

	for _, tc := range cases {
		_, err := Profile([]byte(tc.raw))
		if !errors.Is(err, tc.want) {
			t.Fatalf("incorrect profile classification: %v", err)
		}
	}
	if _, err := Profile([]byte(`{"locale":"ja","address":{"country":"日本"}}`)); err != nil {
		t.Fatal(err)
	}
}

// TestPasswordRulesRetainCategories 验证字符和重复出现的错误
func TestPasswordRulesRetainCategories(t *testing.T) {
	if !errors.Is(checkPasswordClasses("alllowercase", 2), apperrors.ErrPasswordClasses) {
		t.Fatal("character category lost")
	}
	for _, value := range []string{"aaaaaaaaaaaa", "abcabcabcabc", "你好你好你好"} {
		if !errors.Is(checkRepeatedPassword(value, true), apperrors.ErrPasswordRepeated) {
			t.Fatal("repeated segment accepted")
		}
	}
	if err := checkRepeatedPassword("abcabcabcabc", false); err != nil {
		t.Fatal(err)
	}
	if err := checkRepeatedPassword("different values", true); err != nil {
		t.Fatal(err)
	}
	settings := Defaults()
	settings.BlockedEmailDomains = []string{"blocked.test"}
	if !errors.Is(CheckEmail(settings, "user@blocked.test"), apperrors.ErrEmailDomainBlocked) {
		t.Fatal("email domain category lost")
	}
}

// TestUnavailablePolicyDoesNotExposeIdentifiers 验证基础设施故障类别
func TestUnavailablePolicyDoesNotExposeIdentifiers(t *testing.T) {
	if _, err := Get(context.Background()); !errors.Is(err, apperrors.ErrPolicyUnavailable) {
		t.Fatal("policy availability category lost")
	}
	if _, err := Locked(context.Background(), "private@example.test"); !errors.Is(err, apperrors.ErrPolicyCacheUnavailable) {
		t.Fatal("cache availability category lost")
	}
}
