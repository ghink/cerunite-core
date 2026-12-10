package installation

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/oidc"
	"xorm.io/xorm"
)

// Options 指定私有安装目录及无人值守安装时可提供的管理员凭据
type Options struct {
	// Directory 指定用于保存部署设置和生成的签名密钥的私有目录
	Directory string
	// Email 指定经部署者确认的首位管理员邮箱
	Email string
	// Password 直接提供首位管理员的初始密码
	Password string
	// PasswordFile 指定挂载的密钥文件，从中读取初始密码
	PasswordFile string
	// TOTP 提供首位管理员的验证器密钥
	TOTP string
	// TOTPFile 指定挂载的密钥文件，从中读取验证器密钥
	TOTPFile string
	// Output 用于输出安装地址和一次性凭据文件的路径
	Output io.Writer
}

// Source 在已保存的部署默认值之上依次应用配置文件、环境变量和命令行参数
type Source func(map[string]any) (*config.Config, error)

type startup struct {
	options  Options
	source   Source
	local    snapshot
	complete bool
}

// Load 加载已保存的部署设置，供维护命令使用
func Load(dir string, source Source) error {
	state, _, err := readState(dir)
	if err != nil {
		return err
	}
	cfg, err := resolveFacilities(source, state.Values)
	if err != nil {
		return err
	}
	return config.Activate(cfg)
}

// Run 根据安装状态选择无人值守安装、受保护的安装页或已安装的服务
func Run(ctx context.Context, options Options, source Source) (*config.Config, error) {
	if strings.TrimSpace(options.Directory) == "" {
		return nil, apperrors.WithField(apperrors.ErrRequestInvalid, "setup_dir")
	}
	s := startup{options: options, source: source}
	cfg, err := s.read()
	if err != nil {
		return nil, err
	}
	if err := cfg.ValidateSetup(); err != nil {
		return nil, err
	}

	// 已绑定的实例必须重新连接其数据库后才能接受请求
	auto := options.Email != "" || options.Password != "" || options.PasswordFile != "" || options.TOTP != "" || options.TOTPFile != ""
	bound := auto || s.local.ID != ""
	hints := cfg.URLs.API != "" && cfg.URLs.Account != "" || cfg.Security.EncryptionKey != "" && cfg.Security.SigningKeyFile != ""
	if bound || hints && cfg.ValidateInfrastructure() == nil {
		ready, err := s.attempt(ctx, cfg, nil, auto)
		if ready != nil || err != nil && (bound || !errors.Is(err, apperrors.ErrDatabaseInitialisation)) {
			return ready, err
		}
	}
	return s.wizard(ctx, cfg)
}

// read 重新读取持久化的安装状态，以便重试时恢复已提交或中断的安装
func (s *startup) read() (*config.Config, error) {
	state, complete, err := readState(s.options.Directory)
	if err != nil {
		return nil, err
	}
	s.local, s.complete = state, complete
	cfg, err := resolveFacilities(s.source, state.Values)
	if err != nil {
		return nil, apperrors.WithContext(err, "startup.config")
	}
	return cfg, nil
}

// attempt 连接选定的数据库并读取其中的实际安装状态
func (s *startup) attempt(ctx context.Context, cfg *config.Config, webOwner *owner, auto bool) (*config.Config, error) {
	// 连接设施前先校验启动所需配置，让配置错误与连接故障可以区分
	if err := cfg.ValidateInfrastructure(); err != nil {
		return nil, err
	}
	db, err := database.Connect(ctx, cfg.Database)
	if err != nil {
		return nil, apperrors.WithCause(apperrors.ErrDatabaseInitialisation, err)
	}
	defer db.Close()
	if !s.complete {
		if err := database.Migrate(db); err != nil {
			return nil, err
		}
	}

	row, err := findInstance(ctx, db.DB().DB)
	if err != nil {
		return nil, err
	}

	// 根据数据库安装记录决定恢复现有实例还是创建首位管理员
	if row != nil {
		if webOwner != nil && s.local.ID == "" {
			return nil, apperrors.ErrInstallationConflict
		}
		return s.reopen(cfg, row)
	}
	if s.complete {
		return nil, apperrors.ErrInstallationConflict
	}
	if !auto && webOwner == nil {
		return nil, nil
	}

	return s.provision(ctx, db, cfg, webOwner, auto)
}

// provision 确定首位管理员并记录安装结果，遇到并发安装时使用已成功提交的结果
func (s *startup) provision(ctx context.Context, db *xorm.Engine, cfg *config.Config, webOwner *owner, auto bool) (*config.Config, error) {
	// 先验证基础设施连接，再尝试在数据库中创建首位管理员
	if err := s.prepare(ctx, cfg); err != nil {
		return nil, err
	}
	if auto {
		o, err := s.options.credentials()
		if err != nil {
			return nil, err
		}
		webOwner = &o
	}

	if err := s.create(ctx, db, cfg, *webOwner); err != nil {
		if auto && errors.Is(err, apperrors.ErrInstallationConflict) {
			prior, readErr := findInstance(ctx, db.DB().DB)
			if readErr != nil {
				return nil, readErr
			}
			if prior != nil {
				latest, readErr := s.read()
				if readErr != nil {
					return nil, readErr
				}
				return s.reopen(latest, prior)
			}
		}
		return nil, err
	}
	if err := finish(s.options.Directory); err != nil {
		return nil, err
	}
	return cfg, nil
}

// reopen 核验已安装的实例身份，并补写安装中断时缺失的回执
func (s *startup) reopen(cfg *config.Config, row *instance) (*config.Config, error) {
	if err := row.apply(cfg, s.local); err != nil {
		return nil, err
	}
	if !s.complete {
		if err := (snapshot{ID: row.id, Values: deploymentValues(cfg)}).stage(s.options.Directory); err != nil {
			return nil, err
		}
		if err := finish(s.options.Directory); err != nil {
			return nil, err
		}
	}
	return cfg, nil
}

// prepare 在创建管理员或安装回执前验证各项基础设施设置
func (s *startup) prepare(ctx context.Context, cfg *config.Config) error {
	if err := initialiseKeys(cfg, s.options.Directory); err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := oidc.ValidateSigningFiles(cfg.Security.SigningKeyFile, cfg.Security.VerificationKeyFiles); err != nil {
		return err
	}
	client, err := cache.Connect(ctx, cfg.Redis)
	if err != nil {
		return apperrors.WithCause(apperrors.ErrCacheInitialisation, err)
	}
	defer client.Close()
	return security.Init(cfg.Security.EncryptionKey, cfg.Security.PasswordConcurrency)
}

// credentials 只在首次无人值守安装时读取挂载的凭据文件
func (o Options) credentials() (owner, error) {
	password, err := secretValue(o.Password, o.PasswordFile, "admin_password")
	if err != nil {
		return owner{}, err
	}
	seed, err := secretValue(o.TOTP, o.TOTPFile, "admin_totp")
	return owner{email: o.Email, password: password, secret: seed}, err
}

// secretValue 在大小限制内读取密钥，并去除挂载文件末尾的换行
func secretValue(value, path, field string) (string, error) {
	// 配置给出文件路径时从文件读取机密，再检查是否取得所需凭据
	if path != "" {
		if value != "" {
			return "", apperrors.WithField(apperrors.ErrRequestInvalid, field)
		}
		file, err := os.Open(path)
		if err != nil {
			return "", stateError(err)
		}
		defer file.Close()

		raw, err := io.ReadAll(io.LimitReader(file, 4097))
		if err != nil {
			return "", stateError(err)
		}
		if len(raw) > 4096 {
			return "", apperrors.WithField(apperrors.ErrRequestInvalid, field)
		}
		value = strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
	}
	if value == "" {
		return "", apperrors.WithField(apperrors.ErrRequestInvalid, field)
	}
	return value, nil
}
