package media

import (
	"context"
	"errors"
	"os"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"xorm.io/xorm"
)

// AvatarObject 持有已打开的存储空间和活跃头像的密钥
type AvatarObject struct {
	store Storage
	key   string
}

// OpenAvatar 使用调用者的数据库解决当前活跃头像的存储问题
func OpenAvatar(ctx context.Context, engine *xorm.Engine, id string) (*AvatarObject, error) {
	if !security.ValidResourceID(id) {
		return nil, apperrors.ErrResourceNotFound
	}

	session := engine.NewSession().Context(ctx)
	defer session.Close()
	var asset Asset

	// 只查找已启用的头像资源，再按资源记录选定实际的存储连接器
	found, err := session.Where("id=? AND state='active'", id).Cols("connector_id", "object_key").Get(&asset)
	if err != nil {
		return nil, apperrors.WithContext(err, "media.avatar.read")
	}
	if !found {
		return nil, apperrors.ErrResourceNotFound
	}

	record, err := connector.GetIn(ctx, session, asset.ConnectorID)
	if err != nil {
		return nil, storageFailure(err)
	}
	store, err := Open(record)
	if err != nil {
		return nil, storageFailure(err)
	}
	return &AvatarObject{store: store, key: asset.ObjectKey}, nil
}

// Fetch 返回已打开的头像图片字节数据或直接下载地址
func (avatar *AvatarObject) Fetch(ctx context.Context) (Download, error) {
	download, err := avatar.store.Fetch(ctx, avatar.key)
	if errors.Is(err, os.ErrNotExist) {
		return Download{}, apperrors.WithCause(apperrors.ErrResourceNotFound, err)
	}
	if err != nil {
		return Download{}, storageFailure(err)
	}
	return download, nil
}

// Close 为这个头像释放的存储空间
func (avatar *AvatarObject) Close() error { return avatar.store.Close() }
