package admin

import (
	"slices"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"xorm.io/xorm"
)

// createClientRecord 持续保留应用设置、拥有的凭据及其审计字段
func createClientRecord(tx *xorm.Session, client *model.Client, req *ApplicationInput, record *model.Audit) error {
	if err := applyApplicationMessaging(tx, req, client); err != nil {
		return err
	}

	if _, err := tx.Insert(client); err != nil {
		return err
	}

	// 应用本身、所属小程序和变更审计在同一事务中登记
	if err := createOwnedMini(tx, client, req.MiniProgram); err != nil {
		return err
	}

	fields, err := applicationChanges(nil, client)
	if err != nil {
		return err
	}

	if req.MiniProgram != nil {
		fields = append(fields, "mini_program")
		slices.Sort(fields)
	}
	setAuditChanges(record, fields)

	return nil
}
