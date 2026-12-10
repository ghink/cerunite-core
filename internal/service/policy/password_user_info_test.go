package policy

import (
	"errors"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// TestPasswordRejectsInternationalAndNationalPhoneNumbers 验证账号电话的两种形式
func TestPasswordRejectsInternationalAndNationalPhoneNumbers(t *testing.T) {
	phone := "+8613800138000"
	user := &model.User{Phone: &phone}
	for _, password := range []string{"example8613800138000!", "example13800138000!"} {
		if err := checkPasswordUserInfo(password, user); !errors.Is(err, apperrors.ErrPasswordUserInfo) {
			t.Fatal("phone fragment accepted in a password")
		}
	}
	if err := checkPasswordUserInfo("example97240312345!", user); err != nil {
		t.Fatal("unrelated number refused", err)
	}
}
