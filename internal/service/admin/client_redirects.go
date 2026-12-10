package admin

import (
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/protocol/redirect"
)

// validateClientURLs 标识回调集合、重复和传输层策略失败
func validateClientURLs(field string, values []string, required, native, development bool) error {
	if len(values) > 20 || required && len(values) == 0 {
		minimum := 0
		if required {
			minimum = 1
		}
		return apperrors.WithFieldRange(apperrors.ErrFieldCollectionSize, field, minimum, 20)
	}

	seen := map[string]bool{}

	for _, value := range values {
		if seen[value] {
			return apperrors.WithField(apperrors.ErrFieldDuplicate, field)
		}
		if !redirect.Valid(value, native, development && !native) || !validClientQuery(field, value) {
			return apperrors.WithField(apperrors.ErrFieldAddress, field)
		}

		seen[value] = true
	}

	return nil
}

// validClientQuery 为选定的回调目的应用响应字段预留
func validClientQuery(field, address string) bool {
	switch field {
	case "redirect_uris":
		return redirect.ValidResponseQuery(address)
	case "post_logout_redirect_uris":
		return redirect.ValidLogoutQuery(address)
	default:
		return true
	}
}
