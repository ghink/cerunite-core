// Package config 加载并验证启动时使用的部署配置
package config

import (
	"encoding/base64"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/validate"

	"go.gh.ink/toolbox/data"
	"golang.org/x/net/publicsuffix"
)

// Config 包含经过验证的部署、安全和基础设施设置
type Config struct {
	// Development 允许经过验证的本地开发设置
	Development bool `mapstructure:"development"`
	// Logging 配置应用日志阈值
	Logging struct {
		// Level 选择最低级的日志严重程度
		Level string `mapstructure:"level"`
	} `mapstructure:"logging"`
	// Server 配置 HTTP 监听器和可信代理边界
	Server struct {
		// Address 选择 HTTP 监听器的主机和端口
		Address string `mapstructure:"address"`
		// TrustedProxies 列出用于客户端地址解析的代理地址或网络
		TrustedProxies []string `mapstructure:"trusted_proxies"`
	} `mapstructure:"server"`
	// URLs 配置不同的公共应用来源
	URLs struct {
		// API 定位公共 API 和协议来源
		API string `mapstructure:"api"`
		// Account 定位账号和管理员界面来源
		Account string `mapstructure:"account"`
	} `mapstructure:"urls"`
	// Database 配置 PostgreSQL 连接和连接池
	Database DatabaseConfig `mapstructure:"database"`
	// Redis 配置共享缓存和协调存储
	Redis RedisConfig `mapstructure:"redis"`
	// Security 配置加密密钥和身份验证限制
	Security struct {
		// EncryptionKey 包含 Base64 编码的凭据加密密钥
		EncryptionKey string `mapstructure:"encryption_key"`
		// VerificationKeyFiles 列出保留的令牌验证密钥文件
		VerificationKeyFiles []string `mapstructure:"verification_key_files"`
		// SigningKeyFile 定位活跃的令牌签名密钥文件
		SigningKeyFile string `mapstructure:"signing_key_file"`
		// RPID 选择基于 WebAuthn 的依赖方域
		RPID string `mapstructure:"rp_id"`
		// PasswordConcurrency 限制同时进行的密码哈希操作
		PasswordConcurrency int `mapstructure:"password_concurrency"`
	} `mapstructure:"security"`
	// Media 配置本地管理的媒体存储
	Media struct {
		// Directory 定位被管理的媒体目录
		Directory string `mapstructure:"directory"`
	} `mapstructure:"media"`
	// Delivery 配置允许的私人通知目的地
	Delivery struct {
		// AllowedCIDRs 列出对出站投递边界的网络例外情况
		AllowedCIDRs []string `mapstructure:"allowed_cidrs"`
	} `mapstructure:"delivery"`
	// Geolocation 配置可选的本地 IP 地址数据库
	Geolocation struct {
		// DatabaseFile 定位本地 IP 位置数据库文件
		DatabaseFile string `mapstructure:"database_file"`
	} `mapstructure:"geolocation"`
}

// RedisConfig 标识实例使用的共享缓存
type RedisConfig struct {
	// Address 选择 Redis 主机和端口
	Address string `mapstructure:"address"`
	// Password 包含 Redis 身份验证密钥
	Password string `mapstructure:"password"`
	// DB 选择 Redis 逻辑数据库
	DB int `mapstructure:"db"`
}

var current atomic.Pointer[Config]

// Get 返回当前已验证的配置
func Get() *Config {
	if cfg := current.Load(); cfg != nil {
		return cfg
	}

	return &Config{}
}

// Validate 验证部署设置并规范可信源的身份
func (c *Config) Validate() error {
	for _, validate := range []func() error{c.ValidateInfrastructure, c.validateSecurity, c.validateOrigins} {
		if err := validate(); err != nil {
			return err
		}
	}

	for _, cidr := range c.Delivery.AllowedCIDRs {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return apperrors.WithResourceID(apperrors.ErrConfigurationDeliveryCIDR, "delivery.allowed_cidrs")
		}
	}

	return nil
}

// ValidateInfrastructure 验证日志、连接、监听器以及可信代理的设置
func (c *Config) ValidateInfrastructure() error {
	if err := c.ValidateSetup(); err != nil {
		return err
	}
	for _, field := range []struct{ key, value string }{
		{"database.host", c.Database.Host}, {"database.name", c.Database.Name}, {"database.user", c.Database.User},
		{"database.ssl_mode", c.Database.SSLMode}, {"redis.address", c.Redis.Address},
	} {
		if field.value == "" {
			return apperrors.WithResourceID(apperrors.ErrConfigurationConnections, field.key)
		}
	}
	return nil
}

// ValidateSetup 在打开向导之前，会检查监听器以及所有提供的连接字段
func (c *Config) ValidateSetup() error {
	if err := c.Database.validateSupplied(); err != nil {
		return err
	}
	if c.Logging.Level == "" {
		c.Logging.Level = "info"

		if c.Development {
			c.Logging.Level = "debug"
		}
	}

	switch c.Logging.Level {
	case "debug", "info", "warn", "error":
	default:
		return apperrors.WithResourceID(apperrors.ErrConfigurationLogLevel, "logging.level")
	}

	if _, _, err := net.SplitHostPort(c.Server.Address); err != nil {
		return apperrors.WithResourceID(apperrors.ErrConfigurationAddress, "server.address")
	}
	// 验证每个受信任的代理点是否为一个地址或网络边界
	for _, proxy := range c.Server.TrustedProxies {
		if net.ParseIP(proxy) == nil {
			if _, _, err := net.ParseCIDR(proxy); err != nil {
				return apperrors.WithResourceID(apperrors.ErrConfigurationProxy, "server.trusted_proxies")
			}
		}
	}

	return nil
}

// validateSecurity 验证密钥材料、哈希能力以及依赖方域
func (c *Config) validateSecurity() error {
	key, err := base64.StdEncoding.DecodeString(c.Security.EncryptionKey)

	if err != nil || len(key) != 32 {
		return apperrors.WithResourceID(apperrors.ErrConfigurationEncryption, "security.encryption_key")
	}

	if c.Security.SigningKeyFile == "" {
		return apperrors.WithResourceID(apperrors.ErrConfigurationSigningKey, "security.signing_key_file")
	}

	if c.Security.PasswordConcurrency < 1 || c.Security.PasswordConcurrency > 16 {
		return apperrors.WithResourceID(apperrors.ErrConfigurationPasswordConcurrency, "security.password_concurrency")
	}

	rp := strings.ToLower(c.Security.RPID)

	if rp == "" || strings.ContainsAny(rp, "/:@ ") || rp != c.Security.RPID {
		return apperrors.WithResourceID(apperrors.ErrConfigurationRPID, "security.rp_id")
	}

	if rp != "localhost" && net.ParseIP(rp) == nil {
		if _, err := publicsuffix.EffectiveTLDPlusOne(rp); err != nil {
			return apperrors.WithResourceID(apperrors.ErrConfigurationPublicSuffix, "security.rp_id")
		}
	}

	return nil
}

// validateOrigins 将一个注册域上的不同应用来源规范化为统一格式
func (c *Config) validateOrigins() error {
	seen := make(map[string]bool)
	site := ""

	for index, destination := range []*string{&c.URLs.API, &c.URLs.Account} {
		key := []string{"urls.api", "urls.account"}[index]
		canonical, domain, err := c.canonicalOrigin(*destination)

		if err != nil {
			return apperrors.WithResourceID(err, key)
		}

		if seen[canonical] {
			return apperrors.WithResourceID(apperrors.ErrConfigurationDistinctOrigins, key)
		}

		// 比较规范化后的站点域，确保账号站和 API 的地址可以配合使用
		if domain != "" && site != "" && domain != site {
			return apperrors.WithResourceID(apperrors.ErrConfigurationSharedDomain, key)
		}

		seen[canonical] = true
		*destination = canonical

		if domain != "" {
			site = domain
		}
	}

	return nil
}

// canonicalOrigin 验证应用程序来源，并返回其序列化后的来源和站点信息
func (c *Config) canonicalOrigin(origin string) (string, string, error) {
	u, err := url.Parse(origin)

	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" || u.Opaque != "" {
		return "", "", apperrors.ErrConfigurationOrigin
	}

	host := strings.ToLower(u.Hostname())
	local := validate.LoopbackHost(host)

	if c.Development && !local {
		return "", "", apperrors.ErrConfigurationDevelopmentOrigin
	}
	if u.Scheme != "https" && !(c.Development && local && u.Scheme == "http") {
		return "", "", apperrors.ErrConfigurationHTTPS
	}

	if host != c.Security.RPID && !strings.HasSuffix(host, data.StrConcat(".", c.Security.RPID)) {
		return "", "", apperrors.ErrConfigurationRPDomain
	}
	// 在比较浏览器来源之前，先对显式的端口进行规范化处理
	canonical := data.StrConcat(u.Scheme, "://", host)

	if port := u.Port(); port != "" {
		number, err := strconv.Atoi(port)

		if err != nil || number < 1 || number > 65535 {
			return "", "", apperrors.ErrConfigurationOriginPort
		}

		if !(u.Scheme == "https" && number == 443) && !(u.Scheme == "http" && number == 80) {
			canonical = data.StrConcat(u.Scheme, "://", net.JoinHostPort(host, strconv.Itoa(number)))
		}
	}

	if local {
		return canonical, "", nil
	}

	domain, err := publicsuffix.EffectiveTLDPlusOne(host)

	if err != nil {
		return "", "", apperrors.ErrConfigurationRegistrableDomain
	}

	return canonical, domain, nil
}
