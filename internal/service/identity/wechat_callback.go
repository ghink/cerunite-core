package identity

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha1" // 计算微信协议所需的消息签名
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"io"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"go.gh.ink/toolbox/data"
)

const wechatCallbackLimit = 64 << 10

// WechatEvent 包含签名、接收者和加密检查后接受的回调
type WechatEvent struct {
	componentAppID string
	// ID 包含用于接收去重验证的已验证载荷摘要
	ID string
	// Kind 标识已验证的平台事件
	Kind string
	// CreatedAt 记录用于排序的签名事件时间
	CreatedAt time.Time
	// AppID 为授权事件识别委托的应用
	AppID string
	// VerifyTicket 包含用于加密存储的已验证组件票据
	VerifyTicket string
}

// wechatXML 解码一个限定的微信回调信封
func wechatXML(raw []byte) (map[string]string, error) {
	if len(raw) == 0 || len(raw) > wechatCallbackLimit {
		return nil, apperrors.ErrPlatformSignature
	}

	d := xml.NewDecoder(bytes.NewReader(raw))
	envelope := new(wechatEnvelope)
	envelope.fields = map[string]string{}

	for {
		token, err := d.Token()

		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil {
			return nil, apperrors.ErrPlatformSignature
		}

		if err := envelope.readToken(token); err != nil {
			return nil, err
		}
	}

	// 所有标记闭合且只有一个根元素时，才接受这份回调消息
	if envelope.depth != 0 || envelope.roots != 1 {
		return nil, apperrors.ErrPlatformSignature
	}

	return envelope.fields, nil
}

// wechatEnvelope 跟踪已验证的回调字段和 XML 嵌套状态
type wechatEnvelope struct {
	fields       map[string]string
	depth, roots int
	field        string
	fieldText    strings.Builder
}

// readToken 验证下一个回调 XML 令牌并记录其字段内容
func (envelope *wechatEnvelope) readToken(token xml.Token) error {
	switch t := token.(type) {
	case xml.StartElement:
		return envelope.startElement(t)
	case xml.EndElement:
		if envelope.depth == 2 {
			// 在字段结束时写入此前累积的文本，分块读取不会截断字段值
			envelope.fields[envelope.field] = envelope.fieldText.String()
			envelope.fieldText.Reset()
		}
		envelope.depth--
		envelope.field = ""

	case xml.CharData:
		if envelope.depth == 2 {
			envelope.fieldText.Write(t)
		} else if strings.TrimSpace(string(t)) != "" {
			return apperrors.ErrPlatformSignature
		}
	case xml.Directive:
		return apperrors.ErrPlatformSignature
	case xml.ProcInst:
		if t.Target != "xml" || envelope.roots != 0 {
			return apperrors.ErrPlatformSignature
		}
	}

	return nil
}

// startElement 验证唯一的回调根，并拒绝重复或嵌套的字段
func (envelope *wechatEnvelope) startElement(t xml.StartElement) error {
	if t.Name.Space != "" || len(t.Attr) != 0 || envelope.depth > 1 {
		return apperrors.ErrPlatformSignature
	}

	if envelope.depth == 0 {
		envelope.roots++

		if envelope.roots != 1 || t.Name.Local != "xml" {
			return apperrors.ErrPlatformSignature
		}
	} else {
		envelope.field = t.Name.Local

		if _, exists := envelope.fields[envelope.field]; exists {
			return apperrors.ErrPlatformSignature
		}

	}

	envelope.depth++
	return nil
}

// decryptMessage 解密并验证一个微信加密的回调
func (c *WechatComponent) decryptMessage(query url.Values, encrypted string, now time.Time, maxAge time.Duration) ([]byte, error) {
	for _, key := range []string{"msg_signature", "timestamp", "nonce"} {
		if len(query[key]) != 1 {
			return nil, apperrors.ErrPlatformSignature
		}
	}

	timestamp, nonce := query.Get("timestamp"), query.Get("nonce")

	if _, err := wechatTimestamp(timestamp, now, maxAge); err != nil || !platformValue(nonce) || len(nonce) > 128 || len(encrypted) > wechatCallbackLimit {
		return nil, apperrors.ErrPlatformSignature
	}

	signature, err := hex.DecodeString(query.Get("msg_signature"))

	if err != nil || len(signature) != sha1.Size {
		return nil, apperrors.ErrPlatformSignature
	}

	// 按平台规定的顺序组合并校验签名输入，再解开回调消息
	parts := []string{c.callbackToken, timestamp, nonce, encrypted}
	sort.Strings(parts)
	expected := sha1.Sum([]byte(strings.Join(parts, "")))

	if subtle.ConstantTimeCompare(signature, expected[:]) != 1 {
		return nil, apperrors.ErrPlatformSignature
	}

	return c.decryptCallbackPayload(encrypted)
}

// VerifyCallbackURL 验证微信回调地址的质询
func (c *WechatComponent) VerifyCallbackURL(query url.Values, now time.Time) (string, error) {
	if len(query["echostr"]) != 1 || len(query.Get("echostr")) > 8192 {
		return "", apperrors.ErrPlatformSignature
	}

	plain, err := c.decryptMessage(query, query.Get("echostr"), now, 10*time.Minute)

	if err != nil || len(plain) > 1024 {
		return "", apperrors.ErrPlatformSignature
	}

	return string(plain), nil
}

// VerifyEvent 验证并解密微信回调事件
func (c *WechatComponent) VerifyEvent(query url.Values, envelope []byte, now time.Time) (*WechatEvent, error) {
	outer, err := wechatXML(envelope)

	if err != nil || outer["AppId"] != c.appID || outer["Encrypt"] == "" {
		return nil, apperrors.ErrPlatformSignature
	}
	// 在验证事件时间戳之前，先重试有界签名投递
	plain, err := c.decryptMessage(query, outer["Encrypt"], now, 24*time.Hour)

	if err != nil {
		return nil, err
	}

	fields, err := wechatXML(plain)

	if err != nil || fields["AppId"] != c.appID {
		return nil, apperrors.ErrPlatformSignature
	}

	created, err := strconv.ParseInt(fields["CreateTime"], 10, 64)
	// 投递重试的事件时间可能比新生成的签名 URL 的时间更早
	if err != nil || created < now.Add(-24*time.Hour).Unix() || created > now.Add(2*time.Minute).Unix() {
		return nil, apperrors.ErrPlatformSignature
	}

	event := &WechatEvent{
		componentAppID: c.appID,
		ID:             data.HexString(sha256.Sum256(plain)),
		Kind:           fields["InfoType"],
		CreatedAt:      time.Unix(created, 0),
	}

	if err := event.readFields(fields); err != nil {
		return nil, err
	}

	return event, nil
}

// decryptCallbackPayload 验证填充、消息长度以及配置的回调接收器
func (c *WechatComponent) decryptCallbackPayload(encrypted string) ([]byte, error) {
	// 解码经过验证的密文，并验证其填充和接收者信息
	ciphertext, err := base64.StdEncoding.Strict().DecodeString(encrypted)

	if err != nil || len(ciphertext) < 32 || len(ciphertext)%aes.BlockSize != 0 {
		return nil, apperrors.ErrPlatformSignature
	}

	block, err := aes.NewCipher(c.aesKey)

	if err != nil {
		return nil, apperrors.ErrPlatformSignature
	}

	plain := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, c.aesKey[:aes.BlockSize]).CryptBlocks(plain, ciphertext)
	padding := int(plain[len(plain)-1])

	if padding < 1 || padding > 32 || padding > len(plain) {
		return nil, apperrors.ErrPlatformSignature
	}

	for _, b := range plain[len(plain)-padding:] {
		if int(b) != padding {
			return nil, apperrors.ErrPlatformSignature
		}
	}

	plain = plain[:len(plain)-padding]

	if len(plain) < 20 {
		return nil, apperrors.ErrPlatformSignature
	}

	length := uint64(binary.BigEndian.Uint32(plain[16:20]))

	if length > uint64(len(plain)-20) || length > wechatCallbackLimit {
		return nil, apperrors.ErrPlatformSignature
	}

	end := 20 + int(length)

	if subtle.ConstantTimeCompare(plain[end:], []byte(c.appID)) != 1 {
		return nil, apperrors.ErrPlatformSignature
	}

	return plain[20:end], nil
}

// readFields 验证处理过的事件类型所需的票据或应用字段
func (event *WechatEvent) readFields(fields map[string]string) error {
	switch event.Kind {
	case "component_verify_ticket":
		if !platformValue(fields["ComponentVerifyTicket"]) {
			return apperrors.ErrPlatformSignature
		}
		event.VerifyTicket = fields["ComponentVerifyTicket"]
	case "authorized", "updateauthorized", "unauthorized":
		if !platformAppID(fields["AuthorizerAppid"]) {
			return apperrors.ErrPlatformSignature
		}
		event.AppID = fields["AuthorizerAppid"]
	default:
		// 确认另一种已验证的事件，无需读取任何字段
	}

	return nil
}
