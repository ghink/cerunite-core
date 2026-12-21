package media

import (
	"context"
	"os"
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"go.gh.ink/toolbox/data"
)

// Download 描述存储的头像如何传输到浏览器
type Download struct {
	// Body 持有由此实例传递的图像字节
	Body []byte
	// Redirect 持有对象存储中直接下载的地址
	Redirect string
}

// Storage 提供头像生命周期所使用的对象操作
type Storage interface {
	// Create 使用新保留的对象密钥存储图像
	Create(context.Context, string, []byte) error
	// Delete 从存储中移除选定的对象
	Delete(context.Context, string) error
	// Fetch 返回对象的图像字节或直接下载地址
	Fetch(context.Context, string) (Download, error)
	// Close 释放已打开存储所持有的资源
	Close() error
}

// storageFactory 为经过验证的连接器打开头像驱动程序
type storageFactory func(connector.Record, map[string]string) (Storage, error)

// avatarDrivers 将存储类型映射到其运行时实现
var avatarDrivers = map[string]storageFactory{
	"local": openLocalStorage,
	"s3": func(record connector.Record, secrets map[string]string) (Storage, error) {
		return openS3(record, secrets), nil
	},
	"cos": func(record connector.Record, secrets map[string]string) (Storage, error) {
		return openCOS(record, secrets), nil
	},
}

// keyValid 验证头像存储对象键
func keyValid(key string) bool {
	parts := strings.Split(key, "/")
	return len(parts) == 2 && security.ValidResourceID(parts[0]) && strings.HasSuffix(parts[1], ".png") &&
		security.ValidResourceID(strings.TrimSuffix(parts[1], ".png"))
}

// Open 打开配置好的头像存储驱动程序
func Open(r connector.Record) (Storage, error) {
	if r.Capability != "avatar" || !security.ValidResourceID(r.ID) {
		return nil, apperrors.ErrAvatarStorageUnavailable
	}

	factory, found := avatarDrivers[r.Kind]
	if !found {
		return nil, apperrors.ErrAvatarStorageUnavailable
	}
	secrets, err := r.Secrets()
	if err != nil {
		return nil, storageFailure(err)
	}
	return factory(r, secrets)
}

// openLocalStorage 打开部署配置好的头像文件系统根目录
func openLocalStorage(_ connector.Record, _ map[string]string) (Storage, error) {
	root, err := os.OpenRoot(config.Get().Media.Directory)
	if err != nil {
		return nil, storageFailure(err)
	}
	return &local{root: root}, nil
}

// storageFailure 在其稳定的公共分类背后保留一个存储原因
func storageFailure(err error) error {
	return apperrors.WithContext(apperrors.WithCause(apperrors.ErrAvatarStorageUnavailable, err), "media.storage")
}

// publicDownload 构建公共存储桶或 CDN 中对象的直接地址
func publicDownload(r connector.Record, key string) (Download, error) {
	base := connector.String(r.Configuration, "public_base_url")

	if !connector.ValidURL(base) {
		return Download{}, apperrors.ErrAvatarStorageUnavailable
	}

	return Download{Redirect: data.StrConcat(strings.TrimRight(base, "/"), "/", key)}, nil
}

// publicAccess 是否该存储桶能够存储未签名地址的对象
func publicAccess(r connector.Record) bool {
	return connector.String(r.Configuration, "access") == "public"
}
