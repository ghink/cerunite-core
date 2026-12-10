package database

import (
	"context"
	"database/sql/driver"
	"errors"
	"io"
	"net"

	"github.com/lib/pq"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// lockNotAvailable 表示未能及时获取数据库锁的 SQLSTATE
const lockNotAvailable = "55P03"

// unavailableClasses 列出可通过重试恢复的 SQLSTATE 错误类别
var unavailableClasses = map[string]bool{
	"08": true, // 连接异常
	"40": true, // 事务回滚，包括序列化失败和死锁
	"53": true, // 资源不足
	"57": true, // 操作员干预，包括取消操作和关闭服务
	"58": true, // 系统错误
}

// QueryFailure 为数据库或连接池错误分类，并记录发现错误的操作
func QueryFailure(err error, operation string) error {
	return apperrors.WithContext(classify(err), operation)
}

// classify 保留已有的应用错误，并返回 database/sql 识别的原始控制信号
func classify(err error, signals ...error) error {
	if err == nil || apperrors.Known(err) {
		return err
	}

	for _, signal := range signals {
		if matchesDriverSignal(err, signal) {
			return signal
		}
	}

	if unavailable(err) {
		return apperrors.WithCause(apperrors.ErrDatabaseUnavailable, err)
	}

	return apperrors.WithCause(apperrors.ErrDatabaseFailure, err)
}

// matchesDriverSignal 检查驱动错误是否仅包含指定控制信号
func matchesDriverSignal(err, signal error) bool {
	if !errors.Is(err, signal) {
		return false
	}

	// 遍历结果集时，套接字读取返回的 EOF 也应视为连接中断
	if _, ok := errors.AsType[net.Error](err); ok {
		return false
	}

	var group interface{ Unwrap() []error }
	if errors.As(err, &group) {
		for _, cause := range group.Unwrap() {
			if !matchesDriverSignal(cause, signal) {
				return false
			}
		}
	}
	return true
}

// unavailable 判断驱动错误是否由连接中断、取消、资源争用或服务端资源不足引起
func unavailable(err error) bool {

	if rejected, ok := errors.AsType[*pq.Error](err); ok {
		return unavailableClasses[string(rejected.Code.Class())] || rejected.Code == lockNotAvailable
	}

	var network net.Error

	return errors.As(err, &network) || errors.Is(err, driver.ErrBadConn) || errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF)
}
