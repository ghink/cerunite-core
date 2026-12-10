package auth

import (
	"errors"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// SessionFailure 对被拒绝的会话或查找进行分类，并记录观察到的操作
func SessionFailure(err error, denied *apperrors.Fault, operation string) error {
	if err == nil {
		return nil
	}

	if errors.Is(err, apperrors.ErrAuthenticationDenied) || errors.Is(err, apperrors.ErrRecordNotFound) {
		err = apperrors.WithCause(denied, err)
	} else if !apperrors.Known(err) {
		err = apperrors.WithCause(apperrors.ErrInternal, err)
	}

	return apperrors.WithContext(err, operation)
}
