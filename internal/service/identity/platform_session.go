package identity

import (
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"xorm.io/xorm"
)

// PlatformIn 通过调用者的现有会话加载选定的提供方
func PlatformIn(tx *xorm.Session, platform string) (*Platforms, error) {
	if platform != "wechat" && platform != "alipay" {
		return nil, apperrors.ErrPlatformInput
	}
	var record connector.Record
	const query = "SELECT id,kind,configuration,sealed_secrets FROM connectors WHERE capability=? AND enabled FOR SHARE"
	found, err := tx.SQL(query, platform).Get(&record)
	if err != nil {
		return nil, apperrors.WithContext(apperrors.WithCause(apperrors.ErrPlatformUnavailable, err), "platform.configuration.read")
	}
	if !found {
		return &Platforms{}, nil
	}
	result, err := configuredPlatform(record, platform)
	if err != nil {
		return nil, apperrors.WithContext(apperrors.WithCause(apperrors.ErrPlatformUnavailable, err), "platform.configuration.decode")
	}
	return result, nil
}
