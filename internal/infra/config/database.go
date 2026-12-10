package config

import (
	"net/netip"
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// DatabaseConfig 持有 PostgreSQL 连接字段和连接池限制
type DatabaseConfig struct {
	// Host 选择 PostgreSQL 主机名或 IP 地址
	Host string `mapstructure:"host"`
	// Port 选择 PostgreSQL 的 TCP 端口
	Port int `mapstructure:"port"`
	// Name 选择 PostgreSQL 数据库
	Name string `mapstructure:"name"`
	// User 选择 PostgreSQL 登录角色
	User string `mapstructure:"user"`
	// Password 包含由操作员提供的登录密码
	Password string `mapstructure:"password"`
	// SSLMode 选择 PostgreSQL 传输层安全模式
	SSLMode string `mapstructure:"ssl_mode"`
	// SSLRootCert 定位 PostgreSQL 的信任根证书
	SSLRootCert string `mapstructure:"ssl_root_cert"`
	// MaxOpen 限制开放的数据库连接
	MaxOpen int `mapstructure:"max_open"`
	// MaxIdle 限制保留的空闲数据库连接数
	MaxIdle int `mapstructure:"max_idle"`
}

// validateSupplied 验证提供的连接字符串以及所有数值型 PostgreSQL 限制
func (c DatabaseConfig) validateSupplied() error {
	_, ipErr := netip.ParseAddr(c.Host)
	if strings.ContainsAny(c.Host, " \t\r\n\x00,/@?#\\[]") || strings.Contains(c.Host, ":") && ipErr != nil {
		return apperrors.WithResourceID(apperrors.ErrConfigurationConnections, "database.host")
	}
	if c.Port < 1 || c.Port > 65535 {
		return apperrors.WithResourceID(apperrors.ErrConfigurationConnections, "database.port")
	}
	if strings.ContainsRune(c.Name, 0) {
		return apperrors.WithResourceID(apperrors.ErrConfigurationConnections, "database.name")
	}
	if strings.ContainsRune(c.User, 0) {
		return apperrors.WithResourceID(apperrors.ErrConfigurationConnections, "database.user")
	}
	if strings.ContainsRune(c.Password, 0) {
		return apperrors.WithResourceID(apperrors.ErrConfigurationConnections, "database.password")
	}

	switch c.SSLMode {
	case "", "disable", "allow", "prefer", "require", "verify-ca", "verify-full":
	default:
		return apperrors.WithResourceID(apperrors.ErrConfigurationConnections, "database.ssl_mode")
	}

	// 连接池的空闲数不能超过总连接数，两个上限在打开数据库前一并检查
	if c.MaxOpen < 1 || c.MaxOpen > 256 || c.MaxIdle < 0 || c.MaxIdle > c.MaxOpen {
		return apperrors.WithResourceID(apperrors.ErrConfigurationPool, "database")
	}
	return nil
}
