package oidc

import (
	"errors"
	"net/http"

	protocol "github.com/zitadel/oidc/v3/pkg/oidc"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/transport/oauthfault"
)

// libraryFaults 将协议库中的错误代码映射到应用错误
var libraryFaults = map[string]*apperrors.Fault{
	string(protocol.InvalidGrant):         apperrors.ErrOAuthInvalidGrant,
	string(protocol.ServerError):          apperrors.ErrInternal,
	string(protocol.AccessDenied):         apperrors.ErrOAuthAccessDenied,
	string(protocol.InvalidRequest):       apperrors.ErrOAuthInvalidRequest,
	string(protocol.UnauthorizedClient):   apperrors.ErrOAuthUnauthorisedClient,
	string(protocol.InvalidScope):         apperrors.ErrOAuthInvalidScope,
	string(protocol.InvalidClient):        apperrors.ErrOAuthInvalidClient,
	string(protocol.UnsupportedGrantType): apperrors.ErrOAuthUnsupportedGrantType,
	string(protocol.LoginRequired):        apperrors.ErrAuthorisationAuthenticationRequired,
	string(protocol.InteractionRequired):  apperrors.ErrInteractionIncomplete,
	string(protocol.RequestNotSupported):  apperrors.ErrOAuthInvalidRequest,
	string(protocol.InvalidTarget):        apperrors.ErrOAuthInvalidRequest,
	"authorization_pending":               apperrors.ErrOAuthAuthorisationPending,
	string(protocol.SlowDown):             apperrors.ErrOAuthSlowDown,
	string(protocol.ExpiredToken):         apperrors.ErrOAuthExpiredToken,
	"unsupported_response_type":           apperrors.ErrOAuthInvalidRequest,
	"consent_required":                    apperrors.ErrConsentDecisionRequired,
	"request_uri_not_supported":           apperrors.ErrOAuthRequestURIUnsupported,
	"invalid_token":                       apperrors.ErrOIDCAccessTokenInvalid,
	"temporarily_unavailable":             apperrors.ErrOAuthServiceUnavailable,
}

// protocolCause 保留该协议类别以及任何更具体的依赖项失败情况
func protocolCause(code string, err error) error {
	fault := libraryFaults[code]
	if original, known := apperrors.Resolve(err); known && (fault == nil || !errors.Is(fault, apperrors.ErrInternal) && apperrors.ServerFailure(err)) {
		fault = original
	}
	return apperrors.WithCause(fault, err)
}

// protocolFault 将某个协议库错误归类为应用错误，并将其作为原因保留
func protocolFault(err error) error {
	var library *protocol.Error

	if !errors.As(err, &library) {
		return err
	}

	return protocolCause(string(library.ErrorType), err)
}

// rejectProtocol 写入错误的 OAuth 错误响应
func rejectProtocol(w http.ResponseWriter, fault error) {
	oauthfault.Write(w, fault)
}
