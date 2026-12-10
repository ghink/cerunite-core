package security

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"go.gh.ink/toolbox/data"
)

// GenerateSigningPair 生成并发布一个新的 RSA 签名密钥对
func GenerateSigningPair(path string) error {
	private, public, err := GenerateSigningMaterial()
	if err != nil {
		return err
	}
	return installSigningPair(path, private, public)
}

// GenerateSigningMaterial 将一个新的 RSA 签名密钥编码为 PKCS 8 格式，并将其公钥编码为 PKIX 格式
func GenerateSigningMaterial() ([]byte, []byte, error) {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return nil, nil, apperrors.WithContext(apperrors.WithCause(apperrors.ErrInternal, err), "keygen.generate")
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, apperrors.WithContext(apperrors.WithCause(apperrors.ErrInternal, err), "keygen.encode.private")
	}
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, nil, apperrors.WithContext(apperrors.WithCause(apperrors.ErrInternal, err), "keygen.encode.public")
	}
	return private, public, nil
}

// installSigningPair 发布完整的密钥文件，不会覆盖现有的密钥
func installSigningPair(path string, private, public []byte) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrInternal, err), "keygen.directory")
	}

	// 先在目标目录写好密钥对，再发布调用方会读取的文件名
	privateTemp, err := stageSigningKey(directory, &pem.Block{Type: "PRIVATE KEY", Bytes: private}, 0600)
	if err != nil {
		return err
	}
	defer os.Remove(privateTemp)
	publicTemp, err := stageSigningKey(directory, &pem.Block{Type: "PUBLIC KEY", Bytes: public}, 0644)
	if err != nil {
		return err
	}
	defer os.Remove(publicTemp)

	// 在验证密钥准备好之后才发布私钥
	if err := os.Link(publicTemp, data.StrConcat(path, ".pub")); err != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrInternal, err), "keygen.publish.public")
	}
	if err := os.Link(privateTemp, path); err != nil {
		// 私钥发布失败时撤回本次创建的公钥，避免留下不完整的密钥对
		rollback := os.Remove(data.StrConcat(path, ".pub"))
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrInternal, errors.Join(err, rollback)), "keygen.publish")
	}
	return nil
}

// stageSigningKey 在密钥变得可见之前，先对其进行写入和同步操作
func stageSigningKey(directory string, block *pem.Block, mode os.FileMode) (string, error) {
	file, err := os.CreateTemp(directory, ".cerunite-key-*")
	if err != nil {
		return "", apperrors.WithContext(apperrors.WithCause(apperrors.ErrInternal, err), "keygen.stage.create")
	}
	name := file.Name()
	writeErr := writeSigningKey(file, block, mode)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		removeErr := os.Remove(name)
		return "", apperrors.WithContext(apperrors.WithCause(apperrors.ErrInternal, errors.Join(err, removeErr)), "keygen.stage")
	}
	return name, nil
}

// writeSigningKey 设置文件权限并写入同步的 PEM 块
func writeSigningKey(file *os.File, block *pem.Block, mode os.FileMode) error {
	if err := file.Chmod(mode); err != nil {
		return err
	}
	if err := pem.Encode(file, block); err != nil {
		return err
	}
	return file.Sync()
}
