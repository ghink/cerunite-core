package oidc

import (
	"database/sql"
	"errors"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

// accessTokenFailure 该代码用于分类被拒绝的持有者权限，同时不会加剧基础设施故障
func accessTokenFailure(err error) error {
	invalid := errors.Is(err, sql.ErrNoRows) || errors.Is(err, apperrors.ErrRecordNotFound) || errors.Is(err, op.ErrInvalidRefreshToken)
	if rejected, ok := errors.AsType[*protocol.Error](err); ok {
		switch rejected.ErrorType {
		case protocol.InvalidGrant, protocol.InvalidClient, protocol.AccessDenied:
			invalid = true
		}
	}
	if invalid {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrOIDCAccessTokenInvalid, err), "oidc.access.authority")
	}
	return err
}
