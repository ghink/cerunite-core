package handler

import (
	"errors"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httpfault"
)

// internalFailureCode 标识所有细节不公开的失败情况
const internalFailureCode = httpfault.InternalCode

// failureText 在不泄露提供的凭据数据的情况下，实施加密的密码限制
func failureText(failure httpfault.Response, locale string, err error) string {
	var length *apperrors.PasswordLengthError
	if failure.Code == apperrors.ErrPasswordLength.Code() && errors.As(err, &length) {
		return i18n.PasswordLength(locale, length.MinimumCharacters, length.MaximumBytes)
	}
	if text, found := i18n.Translation(locale, failure.Code); found {
		return text
	}
	if failure.Fallback != "" {
		return failure.Fallback
	}
	return i18n.Error(locale, internalFailureCode)
}

// recoveryKeys 列出具有客户端恢复动作的故障
var recoveryKeys = []struct {
	key    string
	faults []*apperrors.Fault
}{
	{"verified_contact_exists", []*apperrors.Fault{apperrors.ErrAccountAlreadyExists}},
	{"verified_contact_missing", []*apperrors.Fault{apperrors.ErrVerifiedAccountMissing}},
	{"verified_account_disabled", []*apperrors.Fault{apperrors.ErrVerifiedAccountDisabled}},
	{"passkey_reauthentication_required", []*apperrors.Fault{apperrors.ErrPasskeyReauthenticationRequired}},
	{"contact_reauthentication_required", []*apperrors.Fault{apperrors.ErrContactReauthenticationRequired}},
	{"reauthentication_required", []*apperrors.Fault{
		apperrors.ErrRecentAuthenticationRequired, apperrors.ErrRecentMFARequired, apperrors.ErrUsernameAuthenticationRequired,
	}},
	{"settings_changed", []*apperrors.Fault{apperrors.ErrSettingsChanged}},
	{"authentication_required", []*apperrors.Fault{
		apperrors.ErrAuthenticationRequired, apperrors.ErrAccountAuthenticationRequired, apperrors.ErrAccountSessionExpired,
		apperrors.ErrAdministratorSessionExpired,
	}},
}

// interfaceErrorKey 选择浏览器客户端在发生故障时可以执行的恢复操作
func interfaceErrorKey(err error) string {
	for _, recovery := range recoveryKeys {
		for _, fault := range recovery.faults {
			if errors.Is(err, fault) {
				return recovery.key
			}
		}
	}

	return ""
}
