package config

import (
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"go.gh.ink/toolbox/data"
)

// validConfig 创建有效的独立部署配置
func validConfig() Config {
	c := Config{}
	c.Server.Address = "127.0.0.1:8080"
	c.URLs.API, c.URLs.Account = "https://api.example.com", "https://account.example.com"
	c.Database = DatabaseConfig{Host: "localhost", Port: 5432, Name: "cerunite", User: "cerunite", SSLMode: "verify-full"}
	c.Database.MaxOpen, c.Database.MaxIdle = 12, 3
	c.Redis.Address = "127.0.0.1:6379"
	c.Security.EncryptionKey = base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
	c.Security.SigningKeyFile = "data/oidc.pem"
	c.Security.RPID = "example.com"
	c.Security.PasswordConcurrency = 2
	return c
}

// TestConfigurationSourcePrecedence 通过文件、环境和类型化的标志检查相同的设置
func TestConfigurationSourcePrecedence(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("CERUNITE_CONFIG", "")
	t.Setenv("CERUNITE_SECURITY_ENCRYPTION_KEY", validConfig().Security.EncryptionKey)
	t.Setenv("CERUNITE_SECURITY_SIGNING_KEY_FILE", "key.pem")
	t.Setenv("CERUNITE_SECURITY_RP_ID", "example.com")
	t.Setenv("CERUNITE_URLS_API", "https://api.example.com")
	t.Setenv("CERUNITE_URLS_ACCOUNT", "https://account.example.com")
	t.Setenv("CERUNITE_SERVER_TRUSTED_PROXIES", "127.0.0.1,192.0.2.0/24")

	if err := Load("", nil); err != nil {
		t.Fatal(err)
	}
	if Get().Database.Port != 5432 || Get().Database.SSLMode != "verify-full" ||
		!slices.Equal(Get().Server.TrustedProxies, []string{"127.0.0.1", "192.0.2.0/24"}) {
		t.Fatal("environment-only configuration lost defaults or list values")
	}

	// 请选择具体的文件，并替换来自更高优先级来源的各个字段
	body := "database:\n  host: file-db\n  port: 6000\n  name: file-name\n  password: file-secret\nredis:\n  db: 4\n"
	if err := os.WriteFile("selected.yaml", []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CERUNITE_CONFIG", "selected.yaml")
	t.Setenv("CERUNITE_DATABASE_HOST", "env-db")
	t.Setenv("CERUNITE_DATABASE_PORT", "6001")
	t.Setenv("CERUNITE_DATABASE_PASSWORD", "")
	t.Setenv("CERUNITE_DEVELOPMENT", "true")

	flags := Flags()
	args := []string{"--database-port=6002", "--development=false", "--redis-db=0",
		"--server-trusted-proxies=::1,127.0.0.1", "--server-trusted-proxies=192.0.2.1"}
	if err := flags.Parse(args); err != nil {
		t.Fatal(err)
	}
	if err := Load("", flags); err != nil {
		t.Fatal(err)
	}
	cfg := Get()
	if cfg.Database.Host != "env-db" || cfg.Database.Port != 6002 || cfg.Database.Name != "file-name" ||
		cfg.Database.Password != "" || cfg.Redis.DB != 0 || cfg.Development {
		t.Fatal("flag, environment and file precedence changed")
	}
	if !slices.Equal(cfg.Server.TrustedProxies, []string{"::1", "127.0.0.1", "192.0.2.1"}) {
		t.Fatal("repeated list flags did not replace the environment list")
	}
}

// TestFlagsOnlyAndFileSelection 检查文件发现、明确的文件失败情况以及仅包含标志的完整部署
func TestFlagsOnlyAndFileSelection(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("CERUNITE_CONFIG", "")
	flags := Flags()
	if err := flags.Parse([]string{
		"--security-encryption-key", validConfig().Security.EncryptionKey, "--security-signing-key-file", "key.pem",
		"--security-rp-id", "localhost", "--development", "--urls-api", "http://localhost:8080", "--urls-account", "http://localhost:3000",
	}); err != nil {
		t.Fatal(err)
	}
	if err := Load("", flags); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile("config.yaml", []byte("database:\n  host: discovered\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Load("", flags); err != nil || Get().Database.Host != "discovered" {
		t.Fatal("default configuration file was not applied", err)
	}
	t.Setenv("CERUNITE_CONFIG", "absent.yaml")
	if err := Load("", flags); !errors.Is(err, os.ErrNotExist) || !errors.Is(err, apperrors.ErrConfigurationRead) {
		t.Fatal("explicit environment file selection lost the read failure", err)
	}
	if err := Load("config.yaml", flags); err != nil {
		t.Fatal("explicit file argument did not take precedence", err)
	}

	t.Setenv("CERUNITE_CONFIG", "")
	if err := os.WriteFile("config.yaml", []byte("database: ["), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Load("", flags); !errors.Is(err, apperrors.ErrConfigurationRead) {
		t.Fatal("malformed default configuration was ignored", err)
	}
}

// TestValidateOriginIsolation 验证来源隔离性
func TestValidateOriginIsolation(t *testing.T) {
	c := validConfig()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*Config){
		"plain HTTP":             func(c *Config) { c.URLs.API = "http://api.example.com" },
		"remote dev HTTP":        func(c *Config) { c.Development = true; c.URLs.API = "http://api.example.com" },
		"remote dev HTTPS":       func(c *Config) { c.Development = true },
		"same origin":            func(c *Config) { c.URLs.API = c.URLs.Account },
		"equivalent HTTPS port":  func(c *Config) { c.URLs.API = data.StrConcat(c.URLs.Account, ":443") },
		"zero-padded HTTPS port": func(c *Config) { c.URLs.API = data.StrConcat(c.URLs.Account, ":0443") },
		"invalid port":           func(c *Config) { c.URLs.Account = data.StrConcat(c.URLs.Account, ":99999") },
		"different site":         func(c *Config) { c.URLs.Account = "https://account.attacker.test" },

		"parent suffix confusion":    func(c *Config) { c.URLs.Account = "https://account.evil-example.com" },
		"path":                       func(c *Config) { c.URLs.Account = data.StrConcat(c.URLs.Account, "/account") },
		"credentials":                func(c *Config) { c.URLs.API = "https://user:secret@api.example.com" },
		"public suffix":              func(c *Config) { c.Security.RPID = "com" },
		"invalid encryption key":     func(c *Config) { c.Security.EncryptionKey = "change-me" },
		"unbounded hash parallelism": func(c *Config) { c.Security.PasswordConcurrency = 100 },
		"invalid proxy":              func(c *Config) { c.Server.TrustedProxies = []string{"https://proxy.example.com"} },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			c := validConfig()
			change(&c)
			if c.Validate() == nil {
				t.Fatal("invalid config accepted")
			}
		})
	}
}

// TestNormaliseBrowserOrigins 验证并标准化浏览器来源
func TestNormaliseBrowserOrigins(t *testing.T) {
	c := validConfig()
	c.URLs.API = "https://API.Example.com:443"
	c.URLs.Account = "https://account.example.com:0443"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.URLs.API != "https://api.example.com" || c.URLs.Account != "https://account.example.com" {
		t.Fatal("configuration does not match browser origins")
	}
	c = validConfig()
	c.Development = true
	c.Security.RPID = "localhost"
	c.URLs.API, c.URLs.Account = "http://localhost:80", "http://localhost"
	if c.Validate() == nil {
		t.Fatal("equivalent HTTP origins accepted")
	}
}

// TestDevelopmentOriginsRequireLoopback 验证开发来源需要循环引用
func TestDevelopmentOriginsRequireLoopback(t *testing.T) {
	c := validConfig()
	c.Development = true
	c.Security.RPID = "localhost"
	c.URLs.API, c.URLs.Account = "http://localhost:8080", "http://localhost:3000"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.Development = false
	if c.Validate() == nil {
		t.Fatal("production accepted HTTP")
	}
}

// TestLoadEnvironmentSecretOverrides 验证加载环境密钥的覆盖情况
func TestLoadEnvironmentSecretOverrides(t *testing.T) {
	contents := `urls:
  api: https://api.example.com
  account: https://account.example.com
security:
  encryption_key: invalid-file-secret
  signing_key_file: data/oidc.pem
  rp_id: example.com
`
	path := filepath.Join(t.TempDir(), "config.yaml")

	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}

	// 加载包含环境值的配置，这些值优先于文件的默认值
	key := validConfig().Security.EncryptionKey
	t.Setenv("CERUNITE_SECURITY_ENCRYPTION_KEY", key)
	t.Setenv("CERUNITE_SERVER_TRUSTED_PROXIES", "172.28.48.10")
	if err := Load(path, nil); err != nil {
		t.Fatal(err)
	}
	if Get().Security.EncryptionKey != key {
		t.Fatal("environment override was not applied")
	}

	if len(Get().Server.TrustedProxies) != 1 || Get().Server.TrustedProxies[0] != "172.28.48.10" {
		t.Fatal("Compose trusted proxy override was not decoded")
	}
	t.Setenv("CERUNITE_SECURITY_ENCRYPTION_KEY", "invalid")
	if err := Load(path, nil); !errors.Is(err, apperrors.ErrConfigurationEncryption) {
		t.Fatal("invalid configuration was accepted")
	}
	if Get().Security.EncryptionKey != key {
		t.Fatal("failed configuration reload replaced valid config")
	}
}

// TestLoadRejectsUnknownConfiguration 验证是否拒绝未知的配置
func TestLoadRejectsUnknownConfiguration(t *testing.T) {
	contents := `urls:
  api: https://api.example.com
  account: https://account.example.com
security:
  encryption_key: MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE=
  signing_key_file: data/oidc.pem
  rp_id: example.com
`
	path := filepath.Join(t.TempDir(), "config.yaml")

	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Load(path, nil); err != nil {
		t.Fatal(err)
	}
	published := Get()

	// 在不更换当前部署配置的情况下，拒绝过时的设置
	for _, input := range []string{
		strings.Replace(contents, "  account: https://account.example.com", "  account: https://account.example.com\n  admin: https://admin.example.com", 1),
		data.StrConcat(contents, "unknown_setting: true\n"),
		data.StrConcat(contents, "database:\n  dsn: obsolete\n"),

		data.StrConcat(contents, "registration: false\n"),
		data.StrConcat(contents, "  session_ttl: 1h\n"),
		data.StrConcat(contents, "  admin_session_ttl: 2h\n"),
		data.StrConcat(contents, "maintenance:\n  retention_batch: 100\n"),

		data.StrConcat(contents, "mail:\n  host: localhost\n"),
		data.StrConcat(contents, "sms:\n  endpoint: https://sms.example.com\n"),
		data.StrConcat(contents, "captcha:\n  site_key: obsolete\n"),
		data.StrConcat(contents, "connectors:\n  wechat:\n    component_app_id: obsolete\n"),
	} {
		if err := os.WriteFile(path, []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		if err := Load(path, nil); err == nil {
			t.Fatal("unknown or removed configuration key accepted")
		}
		if Get() != published {
			t.Fatal("invalid configuration replaced the active configuration")
		}
	}
}

// TestConfigurationDiagnosticsIdentifyKeys 检查部署失败，识别没有值的字段
func TestConfigurationDiagnosticsIdentifyKeys(t *testing.T) {
	settings := validConfig()
	settings.URLs.Account = "https://private:credential@example.com/path"
	detail := apperrors.Describe(settings.Validate())
	if len(detail.ResourceIDs) != 1 || detail.ResourceIDs[0] != "urls.account" {
		t.Fatal("invalid origin lost its configuration key", detail)
	}
	settings = validConfig()
	settings.Logging.Level = "unknown"
	if !errors.Is(settings.Validate(), apperrors.ErrConfigurationLogLevel) {
		t.Fatal("unknown logging threshold accepted")
	}
	for _, level := range []string{"debug", "info", "warn", "error"} {
		settings.Logging.Level = level
		if err := settings.Validate(); err != nil {
			t.Fatal("supported logging threshold rejected", err)
		}
	}
}

// TestDatabaseDiagnosticsIdentifyFields 验证无效的连接字段，以生成安全且可操作的错误
func TestDatabaseDiagnosticsIdentifyFields(t *testing.T) {
	for key, change := range map[string]func(*DatabaseConfig){
		"host":     func(c *DatabaseConfig) { c.Host = "postgres://private:credential@localhost" },
		"port":     func(c *DatabaseConfig) { c.Port = 65536 },
		"name":     func(c *DatabaseConfig) { c.Name = "" },
		"user":     func(c *DatabaseConfig) { c.User = "" },
		"password": func(c *DatabaseConfig) { c.Password = "private\x00credential" },
		"ssl_mode": func(c *DatabaseConfig) { c.SSLMode = "invalid" },
	} {
		c := validConfig()
		change(&c.Database)
		err := c.Validate()
		if !errors.Is(err, apperrors.ErrConfigurationConnections) || !slices.Equal(apperrors.Describe(err).ResourceIDs, []string{data.StrConcat("database.", key)}) {
			t.Errorf("invalid field %s lost its configuration diagnostic", key)
		}
	}
}
