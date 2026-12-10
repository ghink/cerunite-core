package admin

import "git.ghink.net/ghink/cerunite-core/internal/service/identity"

// directMiniAuditSnapshot 分离可编辑的平台字段，不包括加密信封或权限修改
func directMiniAuditSnapshot(connection *identity.Connection, credentials identity.DirectCredentials) (configurationSnapshot, error) {
	fields := map[string]any{
		"platform": connection.Platform, "app_id": connection.AppID, "name": connection.Name, "status": connection.Status,
	}

	for name, value := range map[string]string{
		"app_secret": credentials.AppSecret, "private_key": credentials.PrivateKey, "public_key": credentials.PublicKey,
	} {
		if value != "" {
			fields[name] = value
		}
	}

	return snapshotConfiguration(fields)
}
