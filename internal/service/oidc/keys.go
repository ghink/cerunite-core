package oidc

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"sync"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"github.com/zitadel/oidc/v3/pkg/op"
)

type keyState struct {
	signer signingKey
	public []op.Key
}

var signingKeyReloadMu sync.Mutex

// supportedRSAKey 验证签发方及其客户端接受的 RSA 参数
func supportedRSAKey(key *rsa.PublicKey) bool {
	return key != nil && key.N != nil && key.N.Sign() > 0 && key.N.BitLen() >= 2048 && key.N.BitLen() <= 8192 &&
		key.N.Bit(0) == 1 && key.E >= 3 && key.E <= 2147483647 && key.E%2 == 1
}

// keyID 获取公共签名密钥标识符
func keyID(key *rsa.PublicKey) (string, error) {
	raw, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:12]), nil
}

// ValidateSigningFiles 在设备开启时，检查安装中的密钥
func ValidateSigningFiles(signing string, verification []string) error {
	_, err := readSigningKeys(signing, verification)
	return err
}

// loadSigningKeys 加载已配置的签名和验证密钥
func loadSigningKeys() (*keyState, error) {
	return readSigningKeys(config.Get().Security.SigningKeyFile, config.Get().Security.VerificationKeyFiles)
}

// readSigningKey 加载并验证活跃的 RSA 签名密钥
func readSigningKey(signingFile string) (*rsa.PrivateKey, error) {
	raw, e := os.ReadFile(signingFile)
	if e != nil {
		return nil, apperrors.WithContext(apperrors.WithCause(apperrors.ErrSigningKeyUnavailable, e), "oidc.keys.read_signing")
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, apperrors.WithContext(apperrors.ErrSigningKeyPEM, "oidc.keys.parse_private")
	}

	// 验证有效的签名密钥
	parsed, e := x509.ParsePKCS8PrivateKey(block.Bytes)
	if e != nil {
		return nil, apperrors.WithContext(apperrors.WithCause(apperrors.ErrSigningKeyPEM, e), "oidc.keys.parse_private")
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok || !supportedRSAKey(&key.PublicKey) {
		return nil, apperrors.WithContext(apperrors.ErrSigningKeyRSA, "oidc.keys.validate_signing")
	}
	if e = key.Validate(); e != nil {
		return nil, apperrors.WithContext(apperrors.WithCause(apperrors.ErrSigningKeyRSA, e), "oidc.keys.validate_signing")
	}
	return key, nil
}

// readSigningKeys 从配置好的密钥文件中准备一个发布快照
func readSigningKeys(signingFile string, verificationFiles []string) (*keyState, error) {
	key, e := readSigningKey(signingFile)
	if e != nil {
		return nil, e
	}

	// 从活动密钥创建初始发布状态
	id, e := keyID(&key.PublicKey)
	if e != nil {
		return nil, apperrors.WithContext(apperrors.WithCause(apperrors.ErrSigningKeyRSA, e), "oidc.keys.identify_signing")
	}
	state := &keyState{signer: signingKey{key, id}, public: []op.Key{&publicKey{&key.PublicKey, id}}}

	// 将配置的验证密钥添加到活动的签名密钥中
	seen := map[string]bool{id: true}
	for _, pattern := range verificationFiles {
		files, e := filepath.Glob(pattern)
		if e != nil {
			return nil, apperrors.WithContext(apperrors.WithCause(apperrors.ErrVerificationKeyPattern, e), "oidc.keys.expand_verification")
		}
		if len(files) == 0 {
			return nil, apperrors.WithContext(apperrors.ErrVerificationKeyPattern, "oidc.keys.expand_verification")
		}
		for _, path := range files {
			pub, e := readVerificationKey(path)
			if e != nil {
				return nil, e
			}

			// 将每个唯一的验证密钥添加一次
			id, e := keyID(pub)
			if e != nil {
				return nil, apperrors.WithContext(apperrors.WithCause(apperrors.ErrVerificationKeyRSA, e), "oidc.keys.identify_verification")
			}
			if seen[id] {
				continue
			}
			if len(state.public) >= 16 {
				return nil, apperrors.WithContext(apperrors.ErrVerificationKeyLimit, "oidc.keys.load_verification")
			}
			seen[id] = true
			state.public = append(state.public, &publicKey{pub, id})
		}
	}
	return state, nil
}

// readVerificationKey 从 PEM 文件中读取一个有限的 RSA 验证密钥
func readVerificationKey(path string) (*rsa.PublicKey, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, apperrors.WithContext(apperrors.WithCause(apperrors.ErrSigningKeyUnavailable, err), "oidc.keys.read_verification")
	}
	defer file.Close()
	return decodeVerificationKey(file)
}

// verificationKeyFileLimit 限制编码后的公钥文件大小（以字节为单位）
const verificationKeyFileLimit = 16 * 1024

// decodeVerificationKey 读取一个有限长度的 PEM 格式数据流，并验证其公开的 RSA 密钥
func decodeVerificationKey(source io.Reader) (*rsa.PublicKey, error) {
	data, err := io.ReadAll(io.LimitReader(source, verificationKeyFileLimit+1))
	if err != nil {
		return nil, apperrors.WithContext(apperrors.WithCause(apperrors.ErrSigningKeyUnavailable, err), "oidc.keys.read_verification")
	}
	if len(data) > verificationKeyFileLimit {
		return nil, apperrors.WithContext(apperrors.ErrVerificationKeySize, "oidc.keys.read_verification")
	}

	// 解码公共密钥并检查其验证参数
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, apperrors.WithContext(apperrors.ErrVerificationKeyPEM, "oidc.keys.parse_public")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, apperrors.WithContext(apperrors.WithCause(apperrors.ErrVerificationKeyPEM, err), "oidc.keys.parse_public")
	}
	pub, ok := parsed.(*rsa.PublicKey)
	if !ok || !supportedRSAKey(pub) {
		return nil, apperrors.WithContext(apperrors.ErrVerificationKeyRSA, "oidc.keys.validate_verification")
	}
	return pub, nil
}

// ReloadSigningKeys 发布经过验证的签名和验证快照
func ReloadSigningKeys() error {
	return ReloadSigningKeysAfter(nil)
}

// ReloadSigningKeysAfter 在持久授权成功后发布验证过的密钥
func ReloadSigningKeysAfter(authorise func() error) error {
	signingKeyReloadMu.Lock()
	defer signingKeyReloadMu.Unlock()
	if S == nil {
		return apperrors.ErrSigningKeyUnavailable
	}
	state, e := loadSigningKeys()
	if e != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrSigningKeyReloadFailed, e), "oidc.keys.prepare")
	}

	// 准备好整套新密钥后再检查授权，全部通过才替换当前签名状态
	if authorise != nil {
		if e := authorise(); e != nil {
			return apperrors.WithContext(e, "oidc.keys.authorise")
		}
	}
	S.keys.Store(state)
	return nil
}

// SigningKeyInfo 返回公共签名和验证密钥元数据
func SigningKeyInfo() map[string]any {
	state := S.keys.Load()
	items := []map[string]any{}
	for _, key := range state.public {
		items = append(items, map[string]any{"kid": key.ID(), "active": key.ID() == state.signer.id, "algorithm": "RS256"})
	}
	return map[string]any{"active_kid": state.signer.id, "keys": items}
}
