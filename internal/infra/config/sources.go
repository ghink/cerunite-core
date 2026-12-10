package config

// cspell:ignore pflag

import (
	"errors"
	"io/fs"
	"os"
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// Flags 定义本次命令调用的部署选项、类型和默认值
func Flags() *pflag.FlagSet {
	flags := pflag.NewFlagSet("configuration", pflag.ContinueOnError)
	flags.Bool("development", false, "Enable local development with loopback origins")
	flags.String("logging-level", "", "Minimum log level (defaults to info, or debug in development)")
	flags.String("server-address", "127.0.0.1:8080", "HTTP listener address")
	flags.StringSlice("server-trusted-proxies", nil, "Trusted proxy addresses or networks")
	flags.String("urls-api", "", "Public API and issuer origin")
	flags.String("urls-account", "", "Public account and administrator origin")

	// 沿用独立的数据库连接参数，服务在启动时组装连接地址
	flags.String("database-host", "127.0.0.1", "PostgreSQL host name or IP address")
	flags.Int("database-port", 5432, "PostgreSQL TCP port")
	flags.String("database-name", "cerunite", "PostgreSQL database name")
	flags.String("database-user", "cerunite", "PostgreSQL login role")
	flags.String("database-password", "", "PostgreSQL password")
	flags.String("database-ssl-mode", "verify-full", "PostgreSQL SSL mode")
	flags.String("database-ssl-root-cert", "", "PostgreSQL root certificate file")
	flags.Int("database-max-open", 12, "Maximum open database connections")
	flags.Int("database-max-idle", 3, "Maximum idle database connections")

	flags.String("redis-address", "127.0.0.1:6379", "Redis host and port")
	flags.String("redis-password", "", "Redis password")
	flags.Int("redis-db", 0, "Redis logical database")
	flags.String("security-encryption-key", "", "Base64-encoded credential encryption key")
	flags.StringSlice("security-verification-key-files", nil, "Retained verification key paths or globs")
	flags.String("security-signing-key-file", "", "Active signing key file")
	flags.String("security-rp-id", "", "WebAuthn relying-party domain")
	flags.Int("security-password-concurrency", 2, "Maximum simultaneous password hashes")

	flags.String("media-directory", "data/media", "Managed media directory")
	flags.StringSlice("delivery-allowed-cidrs", nil, "Permitted private delivery networks")
	flags.String("geolocation-database-file", "", "Local IP geolocation database file")
	return flags
}

// settingKey 将部署命令行选项映射到配置文件中的对应键
func settingKey(name string) string {
	section, field, nested := strings.Cut(name, "-")
	if !nested {
		return name
	}
	return strings.Join([]string{section, strings.ReplaceAll(field, "-", "_")}, ".")
}

// configurationLoader 将每个选项绑定到配置文件键和环境变量
func configurationLoader(flags *pflag.FlagSet) *viper.Viper {
	v := viper.New()
	v.SetConfigType("yaml")
	v.SetEnvPrefix("CERUNITE")
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	v.AllowEmptyEnv(true)

	// 每个命令行选项与环境变量共用同一个配置键
	flags.VisitAll(func(flag *pflag.Flag) {
		key := settingKey(flag.Name)
		_ = v.BindPFlag(key, flag)
		_ = v.BindEnv(key)
	})
	return v
}

// readConfiguration 读取指定文件，未指定时查找工作目录中的可选文件 config.yaml
func readConfiguration(v *viper.Viper, path string) error {
	if path == "" {
		path = os.Getenv("CERUNITE_CONFIG")
	}
	optional := path == ""
	if optional {
		path = "config.yaml"
	}
	v.SetConfigFile(path)

	if err := v.ReadInConfig(); err != nil && !(optional && errors.Is(err, fs.ErrNotExist)) {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrConfigurationRead, err), "config.read")
	}
	return nil
}

// Load 合并各部署配置来源，校验成功后使配置生效
func Load(path string, flags *pflag.FlagSet) error {
	cfg, err := Read(path, flags, nil)
	if err != nil {
		return err
	}
	return Activate(cfg)
}

// Read 合并各部署配置来源，优先于安装目录保存的默认值
func Read(path string, flags *pflag.FlagSet, defaults map[string]any) (*Config, error) {
	if flags == nil {
		flags = Flags()
	}
	v := configurationLoader(flags)

	// 把安装快照作为默认值，显式提供的文件、环境变量或命令行设置可以覆盖它
	for name, value := range defaults {
		v.SetDefault(name, value)
	}
	if err := readConfiguration(v, path); err != nil {
		return nil, err
	}

	// 严格解码最终配置，拼错的键会在启动阶段报告
	cfg := new(Config)
	if err := v.UnmarshalExact(cfg); err != nil {
		return nil, apperrors.WithContext(apperrors.WithCause(apperrors.ErrConfigurationDecode, err), "config.decode")
	}
	return cfg, nil
}

// Activate 使经过完整校验的运行时配置生效
func Activate(cfg *Config) error {
	if err := cfg.Validate(); err != nil {
		return apperrors.WithContext(err, "config.validate")
	}

	current.Store(cfg)
	return nil
}
