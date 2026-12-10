package apperrors

// ErrContactReauthenticationRequired 一种无需密码即可识别的账号，需要确认联系代码
var ErrContactReauthenticationRequired = newFault(
	"contact_reauthentication_required",
	KindForbidden,
	"confirm a verification code sent to your contact to continue",
)

// ErrContactReauthenticationUnavailable 无法使用联系代码确认账号身份
var ErrContactReauthenticationUnavailable = newFault(
	"contact_reauthentication_unavailable",
	KindInvalid,
	"verification code confirmation is unavailable for this account",
)
