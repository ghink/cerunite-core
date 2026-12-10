package auth_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

type virtualPasskey struct {
	key *ecdsa.PrivateKey
	id  []byte
	uid string
}

// newVirtualPasskey 为隔离测试创建一个虚拟通行密钥认证器
func newVirtualPasskey(t *testing.T, uid string) *virtualPasskey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 32)
	if _, err = rand.Read(id); err != nil {
		t.Fatal(err)
	}
	return &virtualPasskey{key, id, uid}
}

// b64 将测试数据编码为 URL 安全的 base64 格式
func b64(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

// register 构建虚拟通行密钥注册响应
func (v *virtualPasskey) register(t *testing.T, options map[string]any, origin string) map[string]any {
	t.Helper()
	user := options["user"].(map[string]any)
	handle, err := base64.RawURLEncoding.DecodeString(user["id"].(string))
	if err != nil || string(handle) != v.uid {
		t.Fatal("WebAuthn options leaked or changed user handle")
	}
	cose, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: v.key.X.FillBytes(make([]byte, 32)), -3: v.key.Y.FillBytes(make([]byte, 32))})
	if err != nil {
		t.Fatal(err)
	}
	rpHash := sha256.Sum256([]byte("localhost"))
	authData := append([]byte{}, rpHash[:]...)
	authData = append(authData, 0x45, 0, 0, 0, 1)

	authData = append(authData, make([]byte, 16)...)
	authData = append(authData, byte(len(v.id)>>8), byte(len(v.id)))
	authData = append(authData, v.id...)
	authData = append(authData, cose...)
	attestation, err := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": authData})
	if err != nil {
		t.Fatal(err)
	}
	client, _ := json.Marshal(map[string]any{"type": "webauthn.create", "challenge": options["challenge"], "origin": origin, "crossOrigin": false})
	return map[string]any{"id": b64(v.id), "rawId": b64(v.id), "type": "public-key", "authenticatorAttachment": "platform",
		"clientExtensionResults": map[string]any{}, "response": map[string]any{"clientDataJSON": b64(client), "attestationObject": b64(attestation),
			"transports": []string{"internal"}}}
}

// assert 构建虚拟通行密钥断言响应
func (v *virtualPasskey) assert(t *testing.T, options map[string]any, origin string, flags byte, counter uint32) map[string]any {
	t.Helper()
	rpHash := sha256.Sum256([]byte("localhost"))
	authData := append([]byte{}, rpHash[:]...)
	authData = append(authData, flags)
	authData = binary.BigEndian.AppendUint32(authData, counter)
	client, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": options["challenge"], "origin": origin, "crossOrigin": false})
	clientHash := sha256.Sum256(client)
	signed := append(append([]byte{}, authData...), clientHash[:]...)
	digest := sha256.Sum256(signed)
	signature, err := ecdsa.SignASN1(rand.Reader, v.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"id": b64(v.id), "rawId": b64(v.id), "type": "public-key", "authenticatorAttachment": "platform",
		"clientExtensionResults": map[string]any{}, "response": map[string]any{"clientDataJSON": b64(client), "authenticatorData": b64(authData),
			"signature": b64(signature), "userHandle": b64([]byte(v.uid))}}
}
