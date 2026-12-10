package account

import (
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	authsvc "git.ghink.net/ghink/cerunite-core/internal/service/auth"
)

// contactUpdateFailure 仅对匹配的联系人约束进行分类，并保留数据库原因，这些信息是私有的
func contactUpdateFailure(err error, column, uid string) error {
	constraint, duplicate := database.UniqueViolation(err)
	if duplicate &&
		(column == "email" && constraint == "users_email_key" || column == "phone" && constraint == "users_phone_key") {
		err = apperrors.WithCause(apperrors.ErrContactInUse, err)
	} else {
		err = authsvc.SessionFailure(err, apperrors.ErrVerificationExpired, "account.contact_update_failure")
	}

	return apperrors.WithResourceID(apperrors.WithContext(err, "account.contact.update"), uid)
}
