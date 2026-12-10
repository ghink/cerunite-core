package identity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

const platformResponseLimit = 1 << 20

// platformPool 该连接池由所有平台客户端共享
var platformPool = newPlatformPool()

// newPlatformPool 构建具有有限响应时间的直接传输层标头等待
func newPlatformPool() *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.ResponseHeaderTimeout = 8 * time.Second
	return transport
}

// platformHTTPClient 在共享平台连接池上创建一个受限的 HTTP 客户端
func platformHTTPClient() *http.Client {
	return &http.Client{
		Transport: platformPool,
		Timeout:   10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// platformRequest 发送一个受限平台请求并验证其响应状态
func platformRequest(ctx context.Context, client *http.Client, method, endpoint, contentType string, body []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))

	if err != nil {
		return nil, apperrors.WithContext(apperrors.WithCause(apperrors.ErrPlatformInput, platformCause(err)), "platform.http.request")
	}

	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}

	req.Header.Set("Accept", "application/json")
	response, err := client.Do(req)

	if err != nil {
		return nil, apperrors.WithContext(apperrors.WithCause(apperrors.ErrPlatformUnavailable, platformCause(err)), "platform.http.send")
	}

	defer response.Body.Close()

	// 平台响应须先通过 HTTP 状态和大小检查，之后才交给业务解码器
	if response.StatusCode != http.StatusOK {
		return nil, apperrors.WithContext(apperrors.ErrPlatformUnavailable, "platform.http.status")
	}

	raw, err := io.ReadAll(io.LimitReader(response.Body, platformResponseLimit+1))

	if err != nil {
		return nil, apperrors.WithContext(apperrors.WithCause(apperrors.ErrPlatformUnavailable, platformCause(err)), "platform.http.read")
	}
	if len(raw) > platformResponseLimit {
		return nil, apperrors.WithContext(apperrors.ErrPlatformUnavailable, "platform.http.size")
	}

	return raw, nil
}

// platformCause 从 URL 错误中移除请求地址，同时保留其根本原因
func platformCause(cause error) error {
	if address, ok := cause.(*url.Error); ok {
		return &url.Error{Op: address.Op, Err: platformCause(address.Err)}
	}
	return cause
}

// platformObject 解码一个 JSON 对象，确保没有重复字段和值字节被修改
func platformObject(raw []byte) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	first, err := d.Token()

	if err != nil || first != json.Delim('{') {
		return nil, apperrors.ErrPlatformRejected
	}

	// 在保留每个签名值的同时，拒绝重复的对象键
	fields := make(map[string]json.RawMessage)

	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)

		if err != nil || !ok {
			return nil, apperrors.ErrPlatformRejected
		}

		if _, exists := fields[name]; exists {
			return nil, apperrors.ErrPlatformRejected
		}

		var value json.RawMessage

		if err := d.Decode(&value); err != nil {
			return nil, apperrors.ErrPlatformRejected
		}

		fields[name] = value
	}

	if last, err := d.Token(); err != nil || last != json.Delim('}') {
		return nil, apperrors.ErrPlatformRejected
	}

	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, apperrors.ErrPlatformRejected
	}

	return fields, nil
}

// platformValue 解码并验证平台响应值
func platformValue(value string) bool {
	return value != "" && len(value) <= 4096 && !strings.ContainsAny(value, "\x00\r\n")
}

// platformAppID 验证平台应用标识符
func platformAppID(value string) bool {
	if value == "" || len(value) > 128 {
		return false
	}

	for _, c := range value {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}

	return true
}

// platformCallback 构建提供方回调地址
func platformCallback(raw, state string) (string, error) {
	u, err := url.Parse(raw)

	if err != nil || len(raw) > 2048 || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" || len(state) != 43 {
		return "", apperrors.ErrPlatformInput
	}

	for _, c := range state {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return "", apperrors.ErrPlatformInput
		}
	}

	q, err := url.ParseQuery(u.RawQuery)

	if err != nil || len(q["state"]) != 0 {
		return "", apperrors.ErrPlatformInput
	}

	q.Set("state", state)
	u.RawQuery = q.Encode()
	return u.String(), nil
}
