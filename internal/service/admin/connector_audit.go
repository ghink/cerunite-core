package admin

import (
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"go.gh.ink/toolbox/data"
)

// connectorAuditSnapshot 选择没有时间戳或加密信封变化的稳定驱动字段
func connectorAuditSnapshot(record connector.Record, secrets map[string]string, driver connector.Driver) (configurationSnapshot, error) {
	fields := map[string]any{"kind": record.Kind, "name": record.Name, "enabled": record.Enabled}

	for _, field := range driver.Fields {
		if strings.HasPrefix(field.Type, "secret") {
			if value := secrets[field.Key]; value != "" {
				fields[data.StrConcat("secrets.", field.Key)] = value
			}
		} else if value, exists := record.Configuration[field.Key]; exists {
			fields[data.StrConcat("configuration.", field.Key)] = value
		}
	}

	return snapshotConfiguration(fields)
}

// auditConnectorChange 使用捕获的原始值记录经过验证的连接器更改
func auditConnectorChange(
	record *model.Audit, before configurationSnapshot, current connector.Record, secrets map[string]string, driver connector.Driver,
) error {
	after, err := connectorAuditSnapshot(current, secrets, driver)

	if err != nil {
		return err
	}

	setAuditChanges(record, changedConfigurationFields(before, after))
	return nil
}

// auditConnectorRemoval 记录无需凭据即可解密的已删除配置
func auditConnectorRemoval(record *model.Audit, current connector.Record) error {
	driver, _ := connector.DriverFor(current.Kind)
	before, err := connectorAuditSnapshot(current, nil, driver)

	if err != nil {
		return err
	}

	if current.SealedSecrets != "" {
		before["secrets"] = []byte("true")
	}

	setAuditChanges(record, changedConfigurationFields(before, nil))
	return nil
}
