package admin

import (
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"
	"xorm.io/xorm"
)

// reserveDelegatedConnection 在锁定目标应用后，保留目录限制
func reserveDelegatedConnection(tx *xorm.Session) error {
	if err := database.LockResource(tx, "platform-connection-capacity"); err != nil {
		return err
	}
	count, err := tx.Count(new(identity.Connection))
	if err != nil {
		return err
	}
	if count >= 100 {
		return apperrors.ErrPlatformConnectionLimit
	}
	return nil
}
