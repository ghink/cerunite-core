package media

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// localReadLimit 限制从服务器存储中读取的头像大小
const localReadLimit = 2 << 20

// local 将头像对象限制在一个部署配置的文件系统根目录下
type local struct{ root *os.Root }

// Create 将头像对象写入文件系统根目录，但不替换现有的对象
func (l *local) Create(ctx context.Context, key string, data []byte) error {
	if !keyValid(key) {
		return apperrors.ErrAvatarStorageUnavailable
	}

	if e := l.root.MkdirAll(filepath.Dir(key), 0700); e != nil {
		return storageFailure(e)
	}

	f, e := l.root.OpenFile(key, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)

	if e != nil {
		return storageFailure(e)
	}

	_, e = f.Write(data)

	if e == nil {
		e = f.Sync()
	}

	closeErr := f.Close()

	// 写入或关闭失败时清理本次创建的文件，避免把不完整的对象当作上传成功
	if e != nil || closeErr != nil {
		_ = l.root.Remove(key)
		return storageFailure(errors.Join(e, closeErr))
	}

	return ctx.Err()
}

// Delete 删除头像对象，并接受一个已经不存在的对象
func (l *local) Delete(_ context.Context, key string) error {
	if !keyValid(key) {
		return apperrors.ErrAvatarStorageUnavailable
	}

	e := l.root.Remove(key)

	if e != nil && !os.IsNotExist(e) {
		return storageFailure(e)
	}

	return nil
}

// Fetch 返回存储的图像字节，以便此实例进行投递
func (l *local) Fetch(_ context.Context, key string) (Download, error) {
	raw, e := l.Read(key)

	if e != nil {
		return Download{}, e
	}

	return Download{Body: raw}, nil
}

// Read 从文件系统根目录读取一个有限大小的头像对象
func (l *local) Read(key string) ([]byte, error) {
	if !keyValid(key) {
		return nil, apperrors.ErrAvatarStorageUnavailable
	}

	f, e := l.root.Open(key)

	if e != nil {
		return nil, storageFailure(e)
	}

	defer f.Close()
	raw, e := io.ReadAll(io.LimitReader(f, localReadLimit))

	if e != nil {
		return nil, storageFailure(e)
	}

	if len(raw) == localReadLimit {
		return nil, apperrors.ErrAvatarStorageUnavailable
	}

	return raw, nil
}

// Close 释放文件系统根目录
func (l *local) Close() error { return l.root.Close() }
