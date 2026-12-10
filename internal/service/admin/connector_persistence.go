package admin

import (
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"xorm.io/xorm"
)

// persistConnectorRecord 将经过验证的配置保存在现有的资源和容量锁定的资源下
func persistConnectorRecord(tx *xorm.Session, r *connector.Record, created bool) error {
	if created {
		// 新建连接器时先锁定容量检查，防止并发创建同时占用最后一个名额
		if err := database.LockResource(tx, "connector-capacity"); err != nil {
			return err
		}

		count, e := tx.Count(new(connector.Record))

		if e != nil {
			return e
		}

		if count >= 100 {
			return apperrors.ErrConnectorLimit
		}

		if _, e = tx.Insert(r); e != nil {
			return e
		}
	} else {
		if _, e := tx.ID(r.ID).Cols("name", "configuration", "sealed_secrets", "enabled", "revision", "updated_at").Update(r); e != nil {
			return e
		}
	}

	return nil
}
