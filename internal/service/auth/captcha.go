package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/deliveryhttp"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"go.gh.ink/json"
	"go.gh.ink/toolbox/data"
)

var captchaHTTP = deliveryhttp.Client()

// CaptchaProof 携带人类验证证据
type CaptchaProof struct {
	// Provider 选择凭证验证服务
	Provider string `json:"provider"`
	// Token 携带旋转门验证令牌
	Token string `json:"token,omitempty"`
	// LotNumber 标识 GeeTest 质询
	LotNumber string `json:"lot_number,omitempty"`
	// CaptchaOutput 携带 GeeTest 质询结果
	CaptchaOutput string `json:"captcha_output,omitempty"`
	// PassToken 携带 GeeTest 完成凭证
	PassToken string `json:"pass_token,omitempty"`
	// GenTime 记录 GeeTest 凭证发布时间，以秒为单位
	GenTime string `json:"gen_time,omitempty"`
}

// CaptchaVerification 持有配置的验证器和配额检查的客户端地址
type CaptchaVerification struct {
	config  connector.CaptchaConfig
	address string
}

// PrepareCaptcha 加载活跃的验证器并检查客户端验证权限
func PrepareCaptcha(ctx context.Context, address string) (*CaptchaVerification, error) {
	cfg, err := connector.Captcha(ctx)
	if errors.Is(err, apperrors.ErrConnectorNotConfigured) {
		return nil, nil
	}
	if err != nil {
		return nil, apperrors.WithContext(apperrors.WithCause(apperrors.ErrCaptchaUnavailable, err), "auth.captcha.connector")
	}

	// 按请求来源单独计数，超过本时间窗口的额度就提前返回
	if allowed, err := cache.Allow(ctx, "captcha-ip", address, 40, time.Minute); err != nil {
		return nil, err
	} else if !allowed {
		return nil, apperrors.ErrRequestRateLimited
	}
	return &CaptchaVerification{config: cfg, address: address}, nil
}

// Verify 在选定的身份验证操作能够继续进行之前，先验证提供方的证据
func (verification *CaptchaVerification) Verify(ctx context.Context, proof CaptchaProof, action string) error {
	return verifyCaptcha(ctx, verification.config, proof, action, verification.address)
}

// verifyCaptcha 验证提供方的凭证，并消耗一次性验证证据
func verifyCaptcha(ctx context.Context, cfg connector.CaptchaConfig, p CaptchaProof, action, ip string) error {
	endpoint, form, err := captchaForm(cfg, p, ip)
	if err != nil {
		return err
	}
	raw, err := requestCaptchaVerification(ctx, endpoint, form)
	if err != nil {
		return err
	}
	if err := validateCaptchaResponse(cfg, p, action, raw); err != nil {
		return err
	}
	if cfg.Provider == "turnstile" {
		return nil
	}

	// 在多个操作、请求和副本中消耗 GeeTest 凭证
	if cache.ForContext(ctx).Redis == nil {
		return apperrors.ErrCaptchaUnavailable
	}
	key, err := cache.Key("captcha-used", security.Digest(strings.Join([]string{cfg.ID, p.LotNumber}, ":")))
	if err != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrCaptchaUnavailable, err), "auth.captcha.replay")
	}
	fresh, e := cache.ForContext(ctx).Redis.SetNX(ctx, key, "1", 10*time.Minute).Result()
	if e != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrCaptchaUnavailable, e), "auth.captcha.replay")
	}
	if !fresh {
		return apperrors.ErrCaptchaInvalid
	}
	return nil
}

// captchaForm 验证凭证字段并构建选定的提供方请求
func captchaForm(cfg connector.CaptchaConfig, p CaptchaProof, ip string) (string, url.Values, error) {
	if p.Provider != cfg.Provider {
		return "", nil, apperrors.ErrCaptchaInvalid
	}
	var form url.Values
	endpoint := ""

	// 构建提供方特定的凭证请求
	switch cfg.Provider {
	case "turnstile":
		if p.Token == "" || len(p.Token) > 2048 || p.LotNumber != "" || p.CaptchaOutput != "" || p.PassToken != "" || p.GenTime != "" {
			return "", nil, apperrors.ErrCaptchaInvalid
		}
		endpoint = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
		form = url.Values{"secret": {cfg.SecretKey}, "response": {p.Token}, "remoteip": {ip}}
	case "geetest":
		if p.Token != "" {
			return "", nil, apperrors.ErrCaptchaInvalid
		}
		for _, v := range []string{p.LotNumber, p.CaptchaOutput, p.PassToken, p.GenTime} {
			if v == "" || len(v) > 4096 || strings.ContainsAny(v, "\x00\r\n") {
				return "", nil, apperrors.ErrCaptchaInvalid
			}
		}
		if len(p.LotNumber) > 256 || len(p.PassToken) > 1024 {
			return "", nil, apperrors.ErrCaptchaInvalid
		}

		at, e := strconv.ParseInt(p.GenTime, 10, 64)
		if e != nil || at < time.Now().Add(-5*time.Minute).Unix() || at > time.Now().Add(time.Minute).Unix() {
			return "", nil, apperrors.ErrCaptchaInvalid
		}
		mac := hmac.New(sha256.New, []byte(cfg.SecretKey))
		mac.Write([]byte(p.LotNumber))
		endpoint = data.StrConcat("https://gcaptcha4.geetest.com/validate?captcha_id=", url.QueryEscape(cfg.PublicKey))
		form = url.Values{
			"lot_number": {p.LotNumber}, "captcha_output": {p.CaptchaOutput},
			"pass_token": {p.PassToken}, "gen_time": {p.GenTime}, "sign_token": {hex.EncodeToString(mac.Sum(nil))},
		}
	default:
		return "", nil, apperrors.ErrCaptchaUnavailable
	}
	return endpoint, form, nil
}

// requestCaptchaVerification 发送一个有界提供者验证请求
func requestCaptchaVerification(ctx context.Context, endpoint string, form url.Values) ([]byte, error) {
	request, e := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if e != nil {
		return nil, apperrors.WithContext(apperrors.WithCause(apperrors.ErrCaptchaUnavailable, e), "auth.captcha.request")
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, e := captchaHTTP.Do(request)
	if e != nil {
		return nil, apperrors.WithContext(apperrors.WithCause(apperrors.ErrCaptchaUnavailable, e), "auth.captcha.request")
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil, apperrors.ErrCaptchaUnavailable
	}
	raw, e := io.ReadAll(io.LimitReader(resp.Body, 16385))
	if e != nil {
		return nil, apperrors.WithContext(apperrors.WithCause(apperrors.ErrCaptchaUnavailable, e), "auth.captcha.response")
	}

	// 读取时预留一个字节判断响应是否超限，再解析验证服务的结果
	if len(raw) > 16384 {
		return nil, apperrors.ErrCaptchaUnavailable
	}
	return raw, nil
}

// validateCaptchaResponse 验证提供方的成功、应用绑定以及身份凭证
func validateCaptchaResponse(cfg connector.CaptchaConfig, p CaptchaProof, action string, raw []byte) error {
	if cfg.Provider == "turnstile" {
		return validateTurnstileResponse(action, raw)
	}

	var result struct {
		Status      string `json:"status"`
		Result      string `json:"result"`
		Code        string `json:"code"`
		CaptchaArgs struct {
			LotNumber string `json:"lot_number"`
			CaptchaID string `json:"captcha_id"`
		} `json:"captcha_args"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrCaptchaUnavailable, err), "auth.captcha.response")
	}
	if result.Status == "error" {
		switch result.Code {
		case "-50002", "-50003", "-50005", "-50301", "-50302", "-50303", "-50304", "-50305", "-50306", "-50307", "-50308":
			return apperrors.ErrCaptchaInvalid
		}
		return apperrors.ErrCaptchaUnavailable
	}

	// 仅接受已完成的验证结果作为提交的凭证
	if result.Status != "success" || (result.Result != "success" && result.Result != "fail") {
		return apperrors.ErrCaptchaUnavailable
	}
	if result.Result == "fail" || result.CaptchaArgs.LotNumber != "" && result.CaptchaArgs.LotNumber != p.LotNumber ||
		result.CaptchaArgs.CaptchaID != "" && result.CaptchaArgs.CaptchaID != cfg.PublicKey {
		return apperrors.ErrCaptchaInvalid
	}
	return nil
}

// validateTurnstileResponse 对验证结果进行分类，并检查其应用绑定
func validateTurnstileResponse(action string, raw []byte) error {
	var result struct {
		Success  *bool    `json:"success"`
		Hostname string   `json:"hostname"`
		Action   string   `json:"action"`
		Codes    []string `json:"error-codes"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrCaptchaUnavailable, err), "auth.captcha.response")
	}

	// 区分被拒绝的用户凭证与提供方及配置故障
	if result.Success == nil || !*result.Success && len(result.Codes) == 0 {
		return apperrors.ErrCaptchaUnavailable
	}
	if !*result.Success {
		for _, code := range result.Codes {
			switch code {
			case "missing-input-response", "invalid-input-response", "timeout-or-duplicate":
			default:
				return apperrors.ErrCaptchaUnavailable
			}
		}
		return apperrors.ErrCaptchaInvalid
	}

	account, _ := url.Parse(config.Get().URLs.Account)
	if result.Hostname != account.Hostname() || result.Action != action {
		return apperrors.ErrCaptchaInvalid
	}
	return nil
}
