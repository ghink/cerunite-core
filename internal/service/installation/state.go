// Package installation 在公共监听器启动之前，先配置并重新启动身份提供方
package installation

import (
	"crypto/rand"
	"encoding/base64"
	stdjson "encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"go.gh.ink/json/v2"
)

// snapshot 保存部署标识和下次启动需要读取的设施参数
type snapshot struct {
	ID     string         `json:"id"`
	Values map[string]any `json:"values"`
}

// resolveFacilities 从操作员表单或私有设置中填充空白安装字段
func resolveFacilities(source Source, values map[string]any) (*config.Config, error) {
	cfg, err := source(values)
	if err != nil || len(values) == 0 {
		return cfg, err
	}
	for key, field := range map[string]*string{
		"urls.api": &cfg.URLs.API, "urls.account": &cfg.URLs.Account, "security.rp_id": &cfg.Security.RPID,
		"security.encryption_key": &cfg.Security.EncryptionKey, "security.signing_key_file": &cfg.Security.SigningKeyFile,
		"database.host": &cfg.Database.Host, "database.name": &cfg.Database.Name, "database.user": &cfg.Database.User,
		"database.password": &cfg.Database.Password, "database.ssl_mode": &cfg.Database.SSLMode,
		"redis.address": &cfg.Redis.Address, "redis.password": &cfg.Redis.Password,
	} {
		if *field == "" {
			*field, _ = values[key].(string)
		}
	}
	return cfg, nil
}

// readState 读取部署快照，并用本地完成标记核对部署标识
func readState(dir string) (snapshot, bool, error) {
	var s snapshot
	raw, err := os.ReadFile(filepath.Join(dir, "deployment.json"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return s, false, stateError(err)
	}
	if err == nil {
		if err := json.Unmarshal(raw, &s, stdjson.DefaultOptionsV1()); err != nil {
			return s, false, stateError(err)
		}
		if s.ID == "" || s.Values == nil {
			return s, false, apperrors.ErrInstallationState
		}
	}

	// 缺少完成标记时返回已读快照，启动流程据此判断要首次安装还是恢复中断的安装
	marker, err := os.ReadFile(filepath.Join(dir, "installed"))
	if errors.Is(err, fs.ErrNotExist) {
		return s, false, nil
	}
	if err != nil {
		return s, false, stateError(err)
	}
	if s.ID == "" || string(marker) != s.ID {
		return s, false, apperrors.ErrInstallationConflict
	}
	return s, true, nil
}

// stateError 在免安装诊断中保留文件失败信息
func stateError(err error) error {
	return apperrors.WithContext(apperrors.WithCause(apperrors.ErrInstallationState, err), "installation.files")
}

// publishFile 将写完的私有文件链接到目标路径，已有并发操作先创建目标时保留其文件
func publishFile(dir, name string, raw []byte) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return stateError(err)
	}

	// 在目标目录中写入并同步临时文件，发布时读者只能看到完整内容
	file, err := os.CreateTemp(dir, ".install-*")
	if err != nil {
		return stateError(err)
	}
	defer os.Remove(file.Name())
	_, writeErr := file.Write(raw)
	if err := errors.Join(writeErr, file.Sync(), file.Close()); err != nil {
		return stateError(err)
	}

	// 硬链接只在目标名空闲时创建，最后同步目录使新文件名持久化
	if err := os.Link(file.Name(), filepath.Join(dir, name)); err != nil {
		return stateError(err)
	}
	return syncDirectory(dir)
}

// syncDirectory 在确认安装过渡过程稳定之前，会进行必要的处理以确保其持久性
func syncDirectory(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return stateError(err)
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return stateError(err)
	}
	return nil
}

// stage 在数据库事务提交之前，保持所选的设施不变
func (s snapshot) stage(dir string) error {
	raw, err := json.Marshal(s, stdjson.DefaultOptionsV1())
	if err != nil {
		return stateError(err)
	}
	err = publishFile(dir, "deployment.json", raw)
	if !errors.Is(err, fs.ErrExist) {
		return err
	}

	// 已有快照时读取原部署标识，再核对重试使用的数据库和加密密钥
	prior, _, err := readState(dir)
	if err != nil {
		return err
	}
	if prior.ID != s.ID {
		return apperrors.ErrInstallationConflict
	}

	// 一个待处理的事务必须在重试时保持相同的数据库身份和主密钥
	for _, key := range []string{"database.host", "database.port", "database.name", "security.encryption_key"} {
		if fmt.Sprint(prior.Values[key]) != fmt.Sprint(s.Values[key]) {
			return apperrors.ErrInstallationConflict
		}
	}
	return nil
}

// finish 标记已完成的数据库安装，并撤销操作员的设置令牌
func finish(dir string) error {
	s, complete, err := readState(dir)
	if err != nil {
		return err
	}
	if s.ID == "" {
		return apperrors.ErrInstallationState
	}

	// 持久化完成标记后再撤销设置令牌，重试也能继续完成清理
	if !complete {
		if err := publishFile(dir, "installed", []byte(s.ID)); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	if err := os.Remove(filepath.Join(dir, "setup-token")); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return stateError(err)
	}
	return syncDirectory(dir)
}

// operatorToken 返回一个私有声明凭据，该凭据由同一卷上的设置过程共享
func operatorToken(dir string) (string, error) {
	path := filepath.Join(dir, "setup-token")
	raw, err := os.ReadFile(path)

	// 多个进程同时初始化时都重新读取最终发布的令牌
	if errors.Is(err, fs.ErrNotExist) {
		if err := publishFile(dir, "setup-token", []byte(security.Token())); err != nil && !errors.Is(err, fs.ErrExist) {
			return "", err
		}
		raw, err = os.ReadFile(path)
	}
	if err != nil {
		return "", stateError(err)
	}

	// 安装令牌直接保存随机值的编码，文件内容格式异常时不能进入设置页
	if !security.ValidPurposeToken(string(raw), "") {
		return "", apperrors.ErrInstallationState
	}
	return string(raw), nil
}

// initialiseKeys 仅在创建全新安装时生成缺失的部署密钥
func initialiseKeys(cfg *config.Config, dir string) error {
	if cfg.Security.EncryptionKey == "" {
		var raw [32]byte
		rand.Read(raw[:])
		cfg.Security.EncryptionKey = base64.StdEncoding.EncodeToString(raw[:])
	}
	if cfg.Security.SigningKeyFile != "" {
		return nil
	}

	path, err := filepath.Abs(filepath.Join(dir, "signing.pem"))
	if err != nil {
		return stateError(err)
	}
	if _, err = os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		private, _, err := security.GenerateSigningMaterial()
		if err != nil {
			return err
		}
		key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})

		// 目标文件已由其他操作创建，按现有文件处理并发或重试
		if err = publishFile(dir, filepath.Base(path), key); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
	} else if err != nil {
		return stateError(err)
	}
	cfg.Security.SigningKeyFile = path
	return nil
}

// deploymentValues 在不重复安装参数的情况下，捕获重新启动的默认部署设置
func deploymentValues(c *config.Config) map[string]any {
	return map[string]any{
		"development": c.Development, "logging.level": c.Logging.Level, "server.address": c.Server.Address, "server.trusted_proxies": c.Server.TrustedProxies,
		"database.host": c.Database.Host, "database.port": c.Database.Port, "database.name": c.Database.Name, "database.user": c.Database.User,
		"database.password": c.Database.Password, "database.ssl_mode": c.Database.SSLMode, "database.ssl_root_cert": c.Database.SSLRootCert,
		"database.max_open": c.Database.MaxOpen, "database.max_idle": c.Database.MaxIdle,
		"redis.address": c.Redis.Address, "redis.password": c.Redis.Password, "redis.db": c.Redis.DB,
		"security.encryption_key": c.Security.EncryptionKey, "security.signing_key_file": c.Security.SigningKeyFile,
		"security.verification_key_files": c.Security.VerificationKeyFiles, "security.password_concurrency": c.Security.PasswordConcurrency,
		"urls.api": c.URLs.API, "urls.account": c.URLs.Account, "security.rp_id": c.Security.RPID,
		"media.directory": c.Media.Directory, "delivery.allowed_cidrs": c.Delivery.AllowedCIDRs, "geolocation.database_file": c.Geolocation.DatabaseFile,
	}
}
