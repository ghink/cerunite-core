package auth

import (
	"context"
	"errors"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/logger"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
)

// verifiedContactAccount 在确认所有者后，解决可操作的账号结果
func verifiedContactAccount(ctx context.Context, challenge *CodeChallenge) (*model.User, error) {
	user, err := repository.ByIdentifier(ctx, challenge.Identifier)

	if err != nil && !errors.Is(err, apperrors.ErrRecordNotFound) {
		return nil, SessionFailure(err, apperrors.ErrAuthenticationVerification, "auth.verified_contact_account")
	}

	if user == nil {
		return nil, apperrors.WithContext(apperrors.ErrVerifiedAccountMissing, "authentication.code.account")
	}

	// 对照账号当前的认证状态，判断先前取得的身份凭据是否仍然有效
	if challenge.UserID != user.ID || challenge.Stamp != AuthStamp(user) {
		return nil, apperrors.WithContext(apperrors.ErrVerificationExpired, "authentication.code.account")
	}

	if user.Disabled {
		return nil, apperrors.WithContext(apperrors.ErrVerifiedAccountDisabled, "authentication.code.account")
	}

	return user, nil
}

// UnlockAfterPasswordChange 在新密码生效后清除登录锁定
func UnlockAfterPasswordChange(ctx context.Context, user *model.User) {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	logger.RetainFailure(ctx, apperrors.WithContext(unlockAccountIdentifiers(cleanup, user), "account.password.unlock"))
}

// unlockAccountIdentifiers 为每一个当前登录标识符清除密码并解锁账号
func unlockAccountIdentifiers(ctx context.Context, user *model.User) error {
	identifiers := []string{}

	for _, contact := range []*string{user.Username, user.Email, user.Phone} {
		if contact != nil {
			identifiers = append(identifiers, *contact)
		}
	}

	return policy.UnlockIdentifiers(ctx, identifiers...)
}
