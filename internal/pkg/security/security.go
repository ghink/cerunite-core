// Package security 提供凭据派生、加密密钥和随机标识符
package security

// cspell:ignore xfmt

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	"go.gh.ink/toolbox/data"
	randomcode "go.gh.ink/toolbox/random/code"
	"go.gh.ink/toolbox/xfmt"
	"golang.org/x/crypto/argon2"
)

// passwordMemory Argon2id 的内存需求是多少，以千字节为单位
const passwordMemory = 19 * 1024

// passwordWorkerWait 限制请求等待 Argon2id 工作协程的时间长度
const passwordWorkerWait = 2 * time.Second

var aead cipher.AEAD
var macKey []byte
var passwordSlots = make(chan struct{}, 2)
var dummySalt = []byte("cerunite-dummy-v1")

// Ready 验证应用加密和身份验证密钥是否已初始化
func Ready() bool { return aead != nil && len(macKey) == sha256.Size }

// DecodeEncryptionKey 验证并解码配置的 32 字节加密密钥
func DecodeEncryptionKey(key string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		return nil, apperrors.WithCause(apperrors.ErrEncryptionKeyInvalid, err)
	}
	if len(raw) != 32 {
		return nil, apperrors.ErrEncryptionKeyInvalid
	}
	return raw, nil
}

// Init 配置应用加密密钥、消息认证密钥以及工作协程的密码
func Init(key string, concurrency int) error {
	raw, err := DecodeEncryptionKey(key)
	if err != nil {
		return err
	}
	if concurrency < 1 || concurrency > 16 {
		return apperrors.ErrPasswordConcurrencyInvalid
	}
	block, err := aes.NewCipher(raw)
	if err != nil {
		return err
	}
	aead, err = cipher.NewGCM(block)
	if err != nil {
		return err
	}

	// 为缓存标识派生独立的摘要密钥，使同一份输入在缓存和数据加密中用途分开
	h := hmac.New(sha256.New, raw)
	_, _ = h.Write([]byte("Cerunite/cache-identifiers/v1"))
	macKey = h.Sum(nil)
	passwordSlots = make(chan struct{}, concurrency)
	return nil
}

// randomBytes 读取请求数量的加密随机字节
func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// randomText 将加密随机生成的字节编码为 URL 安全字符串
func randomText(n int) string { return base64.RawURLEncoding.EncodeToString(randomBytes(n)) }

// ManagementTokenPrefix 为管理 API 颁发的访问令牌
const ManagementTokenPrefix = "mgt_"

// PersonalTokenPrefix 为个人 API 颁发的访问令牌
const PersonalTokenPrefix = "pat_"

const opaqueTokenBytes = 32

// ValidPurposeToken 验证一个带有特定前缀和不可见令牌值的断言
func ValidPurposeToken(value, prefix string) bool {
	encoded, found := strings.CutPrefix(value, prefix)
	if !found || len(encoded) != base64.RawURLEncoding.EncodedLen(opaqueTokenBytes) {
		return false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	return err == nil && len(decoded) == opaqueTokenBytes
}

// Token 生成一个 32 字节的随机不透明凭据
func Token() string { return randomText(opaqueTokenBytes) }

// RecoveryCode 生成随机的一次性账号恢复代码
func RecoveryCode() string { return randomText(12) }

// MailMessageNonce 生成出站邮件标识符的随机部分
func MailMessageNonce() string { return randomText(18) }

// Digest 返回值的十六进制 SHA-256 摘要
func Digest(s string) string { return data.HexString(sha256.Sum256([]byte(s))) }

// MAC 使用配置的应用密钥验证一个值
func MAC(s string) (string, error) {
	if len(macKey) != sha256.Size {
		return "", apperrors.WithContext(apperrors.ErrSecurityNotInitialised, "security.mac")
	}
	h := hmac.New(sha256.New, macKey)
	_, _ = h.Write([]byte(s))
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Equal 在常数时间内比较两个值
func Equal(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// UUID 生成数据库账号标识符
func UUID() string {
	b := randomBytes(16)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return xfmt.SprintfGeneric("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// UID 为新账号、连接器和媒体资源生成同时含有字母和数字的标识符
func UID() string {
	for {
		value := randomcode.Mixed(12, true, true, false, false)
		if ValidResourceID(value) {
			return value
		}
	}
}

// ValidUID 接受含至少一个小写字母的十二位账号标识符，允许保留纯字母的原始 UID
func ValidUID(s string) bool {
	if len(s) != 12 {
		return false
	}
	letter := false
	for _, c := range []byte(s) {
		if c >= 'a' && c <= 'z' {
			letter = true
		} else if c < '0' || c > '9' {
			return false
		}
	}
	return letter
}

// ValidResourceID 保留连接器和媒体资源对数字的要求
func ValidResourceID(s string) bool {
	return ValidUID(s) && strings.ContainsAny(s, "0123456789")
}

// Code 生成随机数字验证码
func Code() string { return randomcode.Number(6) }

// PasswordValid 检查支持的密码字节长度
func PasswordValid(password string) bool { return len(password) >= 12 && len(password) <= 128 }

// derive 等待一个有限的工作协程槽位，并生成一个 Argon2id 密码哈希值
func derive(ctx context.Context, password string, salt []byte) ([]byte, error) {
	slots := passwordSlots
	if err := acquirePasswordWorker(ctx, slots, passwordWorkerWait); err != nil {
		return nil, err
	}
	defer func() { <-slots }()

	if err := ctx.Err(); err != nil {
		return nil, passwordWorkerFailure(err)
	}
	hash := argon2.IDKey([]byte(password), salt, 2, passwordMemory, 1, 32)
	if err := ctx.Err(); err != nil {
		return nil, passwordWorkerFailure(err)
	}
	return hash, nil
}

// acquirePasswordWorker 在调用者或队列截止时间到期之前允许派生
func acquirePasswordWorker(ctx context.Context, slots chan struct{}, wait time.Duration) error {
	if err := ctx.Err(); err != nil {
		return passwordWorkerFailure(err)
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case slots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return passwordWorkerFailure(ctx.Err())
	case <-timer.C:
		return passwordWorkerFailure(context.DeadlineExceeded)
	}
}

// passwordWorkerFailure 保留取消操作，并因服务可用性类别导致等待
func passwordWorkerFailure(err error) error {
	return apperrors.WithContext(apperrors.WithCause(apperrors.ErrServiceUnavailable, err), "security.password_worker")
}

// HashPassword 在没有请求上下文的情况下，为调用者哈希密码
func HashPassword(password string) (string, error) {
	return HashPasswordContext(context.Background(), password)
}

// HashPasswordContext 使用随机盐值和限定工作协程的权限，对密码进行哈希处理
func HashPasswordContext(ctx context.Context, password string) (string, error) {
	if !PasswordValid(password) {
		return "", apperrors.ErrPasswordByteLength
	}
	salt := randomBytes(16)
	hash, err := derive(ctx, password, salt)
	if err != nil {
		return "", err
	}
	return data.StrConcat("$argon2id$v=19$m=19456,t=2,p=1$", base64.RawStdEncoding.EncodeToString(salt), "$", base64.RawStdEncoding.EncodeToString(hash)), nil
}

// VerifyPassword 检查一个没有请求上下文的调用者的哈希值
func VerifyPassword(hash, password string) bool {
	valid, err := VerifyPasswordContext(context.Background(), hash, password)
	return err == nil && valid
}

// VerifyPasswordContext 验证一个固定成本的哈希值，同时限制工作协程的准入数量
func VerifyPasswordContext(ctx context.Context, hash, password string) (bool, error) {
	parts := strings.Split(hash, "$")
	valid := len(parts) == 6 && parts[0] == "" && parts[1] == "argon2id" && parts[2] == "v=19" && parts[3] == "m=19456,t=2,p=1" && len(password) <= 128
	salt, expected := dummySalt, make([]byte, 32)
	if valid {
		decodedSalt, e1 := base64.RawStdEncoding.Strict().DecodeString(parts[4])
		decodedHash, e2 := base64.RawStdEncoding.Strict().DecodeString(parts[5])
		valid = e1 == nil && e2 == nil && len(decodedSalt) == 16 && len(decodedHash) == 32
		if valid {
			salt, expected = decodedSalt, decodedHash
		}
	}
	if len(password) > 128 {
		password = "invalid oversized password"
	}

	// 用存储的盐和相同的参数派生候选摘要，再核对密码
	actual, err := derive(ctx, password, salt)
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(actual, expected) == 1 && valid, nil
}

// Seal 加密并验证存储的秘密
func Seal(plaintext string) (string, error) {
	if aead == nil {
		return "", apperrors.ErrSecurityNotInitialised
	}
	nonce := randomBytes(aead.NonceSize())
	out := aead.Seal(nonce, nonce, []byte(plaintext), []byte("Cerunite/sealed/v1"))
	return data.StrConcat("v1.", base64.RawURLEncoding.EncodeToString(out)), nil
}

// Open 解密并验证存储的秘密
func Open(sealed string) (string, error) {
	if aead == nil {
		return "", apperrors.ErrSecurityNotInitialised
	}
	if !strings.HasPrefix(sealed, "v1.") {
		return "", apperrors.ErrSealedValueUnsupported
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimPrefix(sealed, "v1."))
	if err != nil || len(raw) < aead.NonceSize()+aead.Overhead() {
		return "", apperrors.ErrSealedValueInvalid
	}
	plaintext, err := aead.Open(nil, raw[:aead.NonceSize()], raw[aead.NonceSize():], []byte("Cerunite/sealed/v1"))
	if err != nil {
		return "", apperrors.ErrSealedValueInvalid
	}
	return string(plaintext), nil
}
