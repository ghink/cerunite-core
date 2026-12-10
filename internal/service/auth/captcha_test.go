package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"git.ghink.net/ghink/cerunite-core/internal/testutil/testenv"
	"github.com/redis/go-redis/v9"
	"go.gh.ink/toolbox/data"
)

type captchaTransport func(*http.Request) (*http.Response, error)

// RoundTrip 提供配置的隔离 HTTP 传输响应
func (f captchaTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestCaptchaProviderVerification 验证人机验证码提供方能核验提交的验证码
func TestCaptchaProviderVerification(t *testing.T) {
	previous := captchaHTTP
	defer func() { captchaHTTP = previous }()
	ctx := context.Background()
	cfg := connector.CaptchaConfig{ID: "test-id", Provider: "geetest", PublicKey: "0123456789abcdef0123456789abcdef", SecretKey: "secret-not-for-client"}
	proof := CaptchaProof{Provider: "geetest", LotNumber: "unique-lot", CaptchaOutput: "output", PassToken: "pass", GenTime: fmt.Sprint(time.Now().Unix())}

	// 检查每个配置的 CAPTCHA 提供方的外部验证请求
	var calls atomic.Int32
	response := `{"status":"success","result":"fail"}`
	captchaHTTP = &http.Client{Transport: captchaTransport(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)

		if r.URL.Scheme != "https" || r.URL.Host != "gcaptcha4.geetest.com" || r.URL.Query().Get("captcha_id") != cfg.PublicKey {
			t.Error("untrusted verification endpoint")
		}
		if e := r.ParseForm(); e != nil {
			t.Error(e)
		}
		mac := hmac.New(sha256.New, []byte(cfg.SecretKey))
		mac.Write([]byte(proof.LotNumber))
		if r.PostForm.Get("sign_token") != hex.EncodeToString(mac.Sum(nil)) || r.PostForm.Get("captcha_output") != proof.CaptchaOutput {
			t.Error("incorrect secondary verification signature")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(response)), Header: http.Header{}}, nil
	})}

	for _, bad := range []CaptchaProof{{Provider: "turnstile", Token: "wrong-provider"}, {Provider: "geetest"},
		{Provider: "geetest", LotNumber: "lot", CaptchaOutput: "out", PassToken: "pass", GenTime: "1"}, {Provider: "geetest", Token: "mixed",
			LotNumber: proof.LotNumber, CaptchaOutput: proof.CaptchaOutput, PassToken: proof.PassToken, GenTime: proof.GenTime}} {
		if e := verifyCaptcha(ctx, cfg, bad, "login", "127.0.0.1"); !errors.Is(e, apperrors.ErrCaptchaInvalid) {
			t.Fatal("invalid proof accepted", e)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("malformed proofs reached provider")
	}
	if e := verifyCaptcha(ctx, cfg, proof, "login", "127.0.0.1"); !errors.Is(e, apperrors.ErrCaptchaInvalid) {
		t.Fatal("failed validation accepted", e)
	}

	// 在公共服务边界处检查凭证、配置和响应失败情况
	for _, test := range []struct {
		body string
		want error
	}{
		{`{"status":"error","code":"-50105"}`, apperrors.ErrCaptchaUnavailable},
		{`{"status":"error","code":"-50305"}`, apperrors.ErrCaptchaInvalid},
		{`{"status":"success","result":"success","captcha_args":{"lot_number":"other"}}`, apperrors.ErrCaptchaInvalid},
		{"not-json", apperrors.ErrCaptchaUnavailable}, {strings.Repeat("x", 16385), apperrors.ErrCaptchaUnavailable},
	} {
		response = test.body
		if e := (&CaptchaVerification{config: cfg, address: "127.0.0.1"}).Verify(ctx, proof, "login"); !errors.Is(e, test.want) {
			t.Fatal("provider response lost its error classification", e)
		}
	}

	response = `{"status":"success","result":"success"}`
	oldRedis := cache.R
	cache.R = nil
	if e := verifyCaptcha(ctx, cfg, proof, "login", "127.0.0.1"); !errors.Is(e, apperrors.ErrCaptchaUnavailable) {
		t.Fatal("Redis outage bypassed replay protection")
	}
	cache.R = oldRedis
}

// TestGeeTestProofSingleUseAcrossConcurrentActions 验证在并发操作中单次使用的 gee 测试凭证
func TestGeeTestProofSingleUseAcrossConcurrentActions(t *testing.T) {
	if e := security.Init(base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901")), 2); e != nil {
		t.Fatal(e)
	}
	address := os.Getenv("CERUNITE_TEST_REDIS")
	if address == "" {
		testenv.Unavailable(t, "requires test Redis")
	}
	client := redis.NewClient(&redis.Options{Addr: address, DB: 8})
	defer client.Close()
	oldRedis, oldHTTP := cache.R, captchaHTTP
	cache.R = client
	defer func() { cache.R = oldRedis; captchaHTTP = oldHTTP }()
	cfg := connector.CaptchaConfig{ID: fmt.Sprint(time.Now().UnixNano()), Provider: "geetest", PublicKey: "captcha", SecretKey: "key"}

	proof := CaptchaProof{Provider: "geetest", LotNumber: "one-lot", CaptchaOutput: "output", PassToken: "pass", GenTime: fmt.Sprint(time.Now().Unix())}
	captchaHTTP = &http.Client{Transport: captchaTransport(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"status":"success","result":"success"}`)), Header: http.Header{}}, nil
	})}
	var winners atomic.Int32
	var wg sync.WaitGroup
	for _, action := range []string{"login", "send_code", "send_link", "login"} {
		wg.Add(1)
		go func(action string) {
			defer wg.Done()

			if e := verifyCaptcha(context.Background(), cfg, proof, action, "127.0.0.1"); e == nil {
				winners.Add(1)
			} else if !errors.Is(e, apperrors.ErrCaptchaInvalid) {
				t.Error(e)
			}
		}(action)
	}
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatal("proof reused across concurrent actions", winners.Load())
	}
}

// TestTurnstileHostnameActionAndFailure 验证转门的主机名、操作及失败情况
func TestTurnstileHostnameActionAndFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if e := os.WriteFile(path, []byte(
		data.StrConcat(
			"urls:\n  api: https://api.example.com\n  account: https://account.example.com\n",
			"security:\n",
			"  encryption_key: MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE=\n",
			"  signing_key_file: unused.pem\n  rp_id: example.com\n",
		)), 0600); e != nil {
		t.Fatal(e)
	}
	if e := config.Load(path, nil); e != nil {
		t.Fatal(e)
	}
	previous := captchaHTTP
	defer func() { captchaHTTP = previous }()
	cfg := connector.CaptchaConfig{Provider: "turnstile", PublicKey: "site", SecretKey: "private"}
	proof := CaptchaProof{Provider: "turnstile", Token: "token"}

	for _, tt := range []struct {
		status int
		body   string
		want   error
	}{{200, `{"success":true,"hostname":"account.example.com","action":"login"}`, nil},
		{200, `{"success":true,"hostname":"evil.example.com","action":"login"}`, apperrors.ErrCaptchaInvalid}, {200,
			`{"success":true,"hostname":"account.example.com","action":"send_code"}`, apperrors.ErrCaptchaInvalid},
		{200, `{"success":false,"error-codes":["invalid-input-response"]}`, apperrors.ErrCaptchaInvalid},
		{200, `{"success":false,"error-codes":["internal-error"]}`, apperrors.ErrCaptchaUnavailable},
		{200, `{"success":false,"error-codes":["invalid-input-secret"]}`, apperrors.ErrCaptchaUnavailable},
		{200, `{}`, apperrors.ErrCaptchaUnavailable},
		{302, `{}`, apperrors.ErrCaptchaUnavailable}, {503, `{}`, apperrors.ErrCaptchaUnavailable}} {

		// 使用每个提供方的响应来调用公共验证器
		captchaHTTP = &http.Client{Transport: captchaTransport(func(r *http.Request) (*http.Response, error) {
			if r.URL.Host != "challenges.cloudflare.com" {
				t.Error("wrong endpoint")
			}
			return &http.Response{StatusCode: tt.status, Body: io.NopCloser(strings.NewReader(tt.body)), Header: http.Header{}}, nil
		})}
		if e := (&CaptchaVerification{config: cfg}).Verify(context.Background(), proof, "login"); !errors.Is(e, tt.want) {
			t.Fatalf("got %v want %v", e, tt.want)
		}
	}
}

// TestCaptchaVerificationRetainsTimeout 在服务边界处验证分类和传输层
func TestCaptchaVerificationRetainsTimeout(t *testing.T) {
	previous := captchaHTTP
	t.Cleanup(func() { captchaHTTP = previous })
	captchaHTTP = &http.Client{Transport: captchaTransport(func(*http.Request) (*http.Response, error) {
		return nil, context.DeadlineExceeded
	})}
	verification := &CaptchaVerification{config: connector.CaptchaConfig{Provider: "turnstile"}}
	err := verification.Verify(context.Background(), CaptchaProof{Provider: "turnstile", Token: "fixture"}, "login")
	var transport *url.Error
	if !errors.Is(err, apperrors.ErrCaptchaUnavailable) || !errors.Is(err, context.DeadlineExceeded) || !errors.As(err, &transport) {
		t.Fatal("verification lost its failure classification or cause")
	}
}
