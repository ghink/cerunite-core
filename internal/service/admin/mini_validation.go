package admin

import (
	"errors"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"go.gh.ink/toolbox/data"
)

// ownedMiniValidation 提取具体的凭据校验错误，保留加密失败原有的错误类别
func ownedMiniValidation(err error) error {
	var validation *apperrors.FieldValidationError

	if !errors.As(err, &validation) {
		return apperrors.WithContext(err, "application.mini_program.seal")
	}

	field := data.StrConcat("mini_program.", validation.Field)

	if validation.Minimum != nil && validation.Maximum != nil {
		if validation.Unit == "bytes" {
			return apperrors.WithFieldByteRange(err, field, *validation.Minimum, *validation.Maximum)
		}

		return apperrors.WithFieldRange(err, field, *validation.Minimum, *validation.Maximum)
	}

	return apperrors.WithField(err, field)
}
