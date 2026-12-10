package auth

import (
	"context"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// reauthenticationPurpose 将联系质询与确认已登录账号绑定
const reauthenticationPurpose = "reauth"

// SendReauthenticationCode 向选定的当前账号联系人发送一个新的质询
func SendReauthenticationCode(ctx context.Context, channel string, request BrowserAuthentication) (string, string, error) {
	session, user := CurrentBrowserAuthority(ctx)
	if session == nil || user == nil || session.Audience != "account" && session.Audience != "admin" {
		return "", "", apperrors.ErrAuthenticationRequired
	}
	channel, identifier, err := reauthenticationContact(user, channel)
	if err != nil {
		return "", "", err
	}
	browser, err := request.challengeBinding()
	if err != nil {
		return "", "", err
	}
	audience := string(browserRequestFor(ctx).audience)
	id, err := SendCode(ctx, identifier, reauthenticationPurpose, browser, audience, user.ID, request.Address, SourceApplication{})
	return id, channel, err
}

// reauthenticationContact 选择已验证的接收确认码的联系人
func reauthenticationContact(u *model.User, channel string) (string, string, error) {
	if u.PasswordHash != "" {
		return "", "", apperrors.ErrContactReauthenticationUnavailable
	}

	if channel != "" && channel != "email" && channel != "phone" {
		return "", "", apperrors.WithContext(apperrors.ErrRequestInvalid, "auth.reauthentication_contact")
	}

	if channel != "phone" && u.Email != nil && *u.Email != "" {
		return "email", *u.Email, nil
	}

	if channel != "email" && u.Phone != nil && *u.Phone != "" {
		return "phone", *u.Phone, nil
	}

	return "", "", apperrors.ErrContactReauthenticationUnavailable
}

// verifyContactReauthentication 验证分配给当前联系人的代码，但不消耗该代码
func verifyContactReauthentication(ctx context.Context, u *model.User, input Reauthentication, browser string) (*CodeChallenge, error) {
	if u.PasswordHash != "" {
		return nil, apperrors.ErrContactReauthenticationUnavailable
	}

	challenge, err := VerifyCode(ctx, input.ChallengeID, input.ContactCode, reauthenticationPurpose, browser, string(browserRequestFor(ctx).audience), false)

	if err != nil {
		return nil, SessionFailure(err, apperrors.ErrVerificationExpired, "auth.verify_contact_reauthentication")
	}

	// 对照账号当前的认证状态，判断先前取得的身份凭据是否仍然有效
	if challenge.UserID != u.ID || challenge.Stamp != AuthStamp(u) || !currentContact(u, challenge.Identifier) {
		return nil, apperrors.ErrVerificationExpired
	}

	return challenge, nil
}

// currentContact 报告某个标识符是否为账号的当前联系人
func currentContact(u *model.User, identifier string) bool {
	for _, contact := range []*string{u.Email, u.Phone} {
		if contact != nil && *contact != "" && *contact == identifier {
			return true
		}
	}

	return false
}

// consumeReauthenticationCode 在续订之前，会先验证已验证的联系码
func consumeReauthenticationCode(ctx context.Context, proof *reauthenticationProof) error {
	if proof.challenge == nil {
		return nil
	}

	// 消费这次已验证的验证码挑战，重复提交时无法再次生效
	if err := ConsumeCode(ctx, proof.challengeID, proof.challenge); err != nil {
		return SessionFailure(err, apperrors.ErrVerificationExpired, "auth.consume_reauthentication_code")
	}

	return nil
}
