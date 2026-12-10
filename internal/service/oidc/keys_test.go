package oidc

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"testing/iotest"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"go.gh.ink/toolbox/xfmt"
)

// TestVerificationLimitCountsUniqueKeys 在发布限制下，检查重叠的文件列表
func TestVerificationLimitCountsUniqueKeys(t *testing.T) {
	dir := t.TempDir()
	key := testutil.Must(rsa.GenerateKey(rand.Reader, 2048))
	private := filepath.Join(dir, "signing.pem")
	raw := testutil.Must(x509.MarshalPKCS8PrivateKey(key))
	if err := os.WriteFile(private, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}), 0600); err != nil {
		t.Fatal(err)
	}

	var files []string
	for i := range 16 {
		public := testutil.Must(rsa.GenerateKey(rand.Reader, 2048)).PublicKey
		raw := testutil.Must(x509.MarshalPKIXPublicKey(&public))
		path := filepath.Join(dir, xfmt.Sprintf("%d.pub", i))
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: raw}), 0600); err != nil {
			t.Fatal(err)
		}
		files = append(files, path)
	}
	for _, patterns := range [][]string{slices.Concat(files[:1], files[:15]), slices.Concat(files[:15], files[:1])} {
		state, err := readSigningKeys(private, patterns)
		if err != nil || len(state.public) != 16 {
			t.Fatal("overlapping keys changed the publication limit", err)
		}
	}
	if _, err := readSigningKeys(private, files); !errors.Is(err, apperrors.ErrVerificationKeyLimit) {
		t.Fatal("extra unique verification key accepted", err)
	}
}

// TestSigningKeyOverlapAndFailedReload 验证签名密钥的重叠情况，以及重新加载是否失败
func TestSigningKeyOverlapAndFailedReload(t *testing.T) {
	dir := t.TempDir()
	key1, _ := rsa.GenerateKey(rand.Reader, 2048)
	key2, _ := rsa.GenerateKey(rand.Reader, 2048)
	private := filepath.Join(dir, "active.pem")
	public := filepath.Join(dir, "overlap.pem")
	writePrivate := func(k *rsa.PrivateKey) {
		raw, _ := x509.MarshalPKCS8PrivateKey(k)
		if e := os.WriteFile(private, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}), 0600); e != nil {
			t.Fatal(e)
		}
	}
	writePublic := func(k *rsa.PrivateKey) {
		raw, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)

		os.WriteFile(public, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: raw}), 0600)
	}

	// 在更换私钥签名令牌之前，先发布所有公钥
	writePrivate(key1)
	writePublic(key2)
	original := S
	defer func() { S = original }()
	S = &Storage{}
	if state, e := readSigningKeys(private, []string{public}); e != nil {
		t.Fatal(e)
	} else {
		S.keys.Store(state)
	}

	firstID, err := keyID(&key1.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(S.keys.Load().public) != 2 || S.keys.Load().signer.id != firstID {
		t.Fatal("prepublished new public key missing")
	}

	// 在保留先前键以进行验证的情况下，切换当前激活的键
	writePrivate(key2)
	writePublic(key1)
	if state, e := readSigningKeys(private, []string{public}); e != nil {
		t.Fatal(e)
	} else {
		S.keys.Store(state)
	}
	state := S.keys.Load()
	secondID, err := keyID(&key2.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if state.signer.id != secondID || len(state.public) != 2 {
		t.Fatal("rotation lost overlap")
	}

	os.WriteFile(private, []byte("broken"), 0600)
	if _, e := readSigningKeys(private, []string{public}); e == nil || S.keys.Load() != state {
		t.Fatal("invalid reload replaced working keys")
	}
}

// TestVerificationKeyReadLimit 验证编码后的密钥边界，并保留来自原始来源的失败信息
func TestVerificationKeyReadLimit(t *testing.T) {
	for _, size := range []int{verificationKeyFileLimit, verificationKeyFileLimit + 1, verificationKeyFileLimit * 2} {
		source := bytes.NewReader(make([]byte, size))
		_, err := decodeVerificationKey(source)
		if size == verificationKeyFileLimit {
			if !errors.Is(err, apperrors.ErrVerificationKeyPEM) {
				t.Fatal("key at the size limit did not reach the PEM decoder")
			}
		} else if !errors.Is(err, apperrors.ErrVerificationKeySize) || size-source.Len() != verificationKeyFileLimit+1 {
			t.Fatal("oversized key was read beyond its bound")
		}
	}
	_, err := decodeVerificationKey(iotest.ErrReader(io.ErrUnexpectedEOF))
	if !errors.Is(err, apperrors.ErrSigningKeyUnavailable) || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("key read failure lost its category or cause")
	}
}

// TestVerificationKeySizeBounds 检查在 SDK 模数限制下已发布的重叠键
func TestVerificationKeySizeBounds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "overlap.pem")
	for _, bits := range []int{2047, 2048, 2049, 8192, 8193} {
		modulus := new(big.Int).SetBit(big.NewInt(1), bits-1, 1)
		raw, err := x509.MarshalPKIXPublicKey(&rsa.PublicKey{N: modulus, E: 65537})
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: raw}), 0600); err != nil {
			t.Fatal(err)
		}
		_, err = readVerificationKey(path)
		if bits >= 2048 && bits <= 8192 && err != nil || (bits < 2048 || bits > 8192) && !errors.Is(err, apperrors.ErrVerificationKeyRSA) {
			t.Fatal("unexpected verification key decision", bits, err)
		}
	}
}
