package identity

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"go.gh.ink/toolbox/data"
)

// TestDirectWechatExchangeTransportBoundaries 验证直接交换，拒绝重定向、失败以及过大的响应
func TestDirectWechatExchangeTransportBoundaries(t *testing.T) {
	c := directWechatFixture(t)
	sessionKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 16))
	valid := data.StrConcat(`{"openid":"direct-openid","session_key":"`, sessionKey, `"}`)
	var mode atomic.Value
	var followed atomic.Int32
	mode.Store("valid")

	// 根据选中的失败情况回答交互，并统计所有后续重定向的次数
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			followed.Add(1)
			_, _ = io.WriteString(w, valid)
			return
		}

		switch mode.Load() {
		case "redirect":
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		case "server failure":
			w.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(w, valid)
		case "oversized":
			_, _ = io.WriteString(w, data.StrConcat(
				`{"openid":"direct-openid","session_key":"`, sessionKey, `","padding":"`,
				strings.Repeat("a", platformResponseLimit), `"}`,
			))
		default:
			_, _ = io.WriteString(w, valid)
		}
	}))
	t.Cleanup(server.Close)
	wechatOrigin(t, server.URL)

	for _, name := range []string{"redirect", "server failure", "oversized"} {
		t.Run(name, func(t *testing.T) {
			mode.Store(name)
			identity, err := ExchangeDirectCode(context.Background(), c, "native-code")

			if identity != nil || !errors.Is(err, apperrors.ErrPlatformUnavailable) {
				t.Fatal("direct exchange accepted an unusable answer", err)
			}
		})
	}

	if followed.Load() != 0 {
		t.Fatal("direct exchange followed a redirect")
	}

	// 相同的端点在正确响应后可以被接受一次
	mode.Store("valid")

	if identity, err := ExchangeDirectCode(context.Background(), c, "native-code"); err != nil || identity.AppSubject.Value != "direct-openid" {
		t.Fatal("valid direct response rejected", err)
	}
}

// TestDirectWechatExchangeRejectsUnsafeSubjects 检查主题是否过长或包含控制字符
func TestDirectWechatExchangeRejectsUnsafeSubjects(t *testing.T) {
	c := directWechatFixture(t)
	sessionKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 16))
	subject := ""
	previous := directPlatformClient.Transport
	directPlatformClient.Transport = platformTransport(func(*http.Request) (*http.Response, error) {
		return platformReply(data.StrConcat(`{"openid":"`, subject, `","session_key":"`, sessionKey, `"}`)), nil
	})
	t.Cleanup(func() { directPlatformClient.Transport = previous })

	for name, value := range map[string]string{
		"over the length limit": strings.Repeat("o", 129),
		"line break":            `direct\nopenid`,
		"null character":        `direct\u0000openid`,
	} {
		t.Run(name, func(t *testing.T) {
			subject = value

			if identity, err := ExchangeDirectCode(context.Background(), c, "native-code"); identity != nil || !errors.Is(err, apperrors.ErrPlatformRejected) {
				t.Fatal("unsafe subject accepted", err)
			}
		})
	}

	subject = strings.Repeat("o", 128)

	if identity, err := ExchangeDirectCode(context.Background(), c, "native-code"); err != nil || identity.AppSubject.Value != subject {
		t.Fatal("subject at the length limit rejected", err)
	}
}
