package testutil

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.gh.ink/toolbox/data"
)

// WechatCallbackCredentials 为回调测试签名合成提供方消息
type WechatCallbackCredentials struct {
	// AppID 标识测试数据组件
	AppID string
	// Token 签署回调查询
	Token string
	// Key 加密测试消息
	Key []byte
}

// Sign 加密一个回调测试数据，并返回其签名的查询和 XML 封装格式
func (credentials WechatCallbackCredentials) Sign(t *testing.T, plain, receiver string, now time.Time) (url.Values, []byte) {
	t.Helper()
	buf := make([]byte, 20)
	copy(buf, "0123456789abcdef")
	binary.BigEndian.PutUint32(buf[16:], uint32(len(plain)))
	buf = append(buf, []byte(plain)...)
	buf = append(buf, []byte(receiver)...)
	padding := 32 - len(buf)%32
	buf = append(buf, bytes.Repeat([]byte{byte(padding)}, padding)...)

	// 使用组件回调密钥对填充后的消息进行加密
	block, err := aes.NewCipher(credentials.Key)
	if err != nil {
		t.Fatal(err)
	}
	cipher.NewCBCEncrypter(block, credentials.Key[:16]).CryptBlocks(buf, buf)
	encrypted := base64.StdEncoding.EncodeToString(buf)

	// 使用回调令牌对加密消息进行签名
	q := url.Values{"timestamp": {strconv.FormatInt(now.Unix(), 10)}, "nonce": {"callback-nonce"}}
	parts := []string{credentials.Token, q.Get("timestamp"), q.Get("nonce"), encrypted}
	sort.Strings(parts)
	sig := sha1.Sum([]byte(strings.Join(parts, "")))
	q.Set("msg_signature", hex.EncodeToString(sig[:]))
	q.Set("echostr", encrypted)
	return q, []byte(data.StrConcat("<xml><AppId>", credentials.AppID, "</AppId><Encrypt><![CDATA[", encrypted, "]]></Encrypt></xml>"))
}

// WechatEventXML 构建包含可选额外字段的普通组件事件文档
func WechatEventXML(appID string, created time.Time, kind, fields string) string {
	return fmt.Sprintf("<xml><AppId>%s</AppId><CreateTime>%d</CreateTime><InfoType>%s</InfoType>%s</xml>", appID, created.Unix(), kind, fields)
}
