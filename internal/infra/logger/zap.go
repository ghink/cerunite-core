// Package logger 记录结构化的服务与基础设施诊断信息
package logger

import (
	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"go.uber.org/zap"
)

// L 持有配置好的结构化应用程序记录器
var L = zap.NewNop()

// Init 配置结构化应用程序记录器
func Init() error {
	cfg, err := configuration(config.Get())
	if err != nil {
		return err
	}
	next, err := cfg.Build()
	if err != nil {
		return err
	}
	L = next
	return nil
}

// configuration 选择部署阈值并禁用隐式日志采样
func configuration(settings *config.Config) (zap.Config, error) {
	cfg := zap.NewProductionConfig()
	level := settings.Logging.Level
	if level == "" {
		level = "info"
	}
	if err := cfg.Level.UnmarshalText([]byte(level)); err != nil {
		return cfg, apperrors.WithResourceID(apperrors.ErrConfigurationLogLevel, "logging.level")
	}
	cfg.Sampling = nil
	cfg.DisableStacktrace = true
	return cfg, nil
}

// Cleanup 清空待处理的应用日志记录
func Cleanup() { _ = L.Sync() }
