package database

import (
	"context"

	"xorm.io/xorm"
)

// engineKey 标识当前操作所选择的数据库
type engineKey struct{}

// WithEngine 为包含请求的请求或工作协程使用的数据库提供数据
func WithEngine(ctx context.Context, engine *xorm.Engine) context.Context {
	return context.WithValue(ctx, engineKey{}, engine)
}

// ForContext 返回操作数据库或配置的过程数据库
func ForContext(ctx context.Context) *xorm.Engine {
	if engine, ok := ctx.Value(engineKey{}).(*xorm.Engine); ok {
		return engine
	}
	return E
}
