package oidc

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	"go.gh.ink/json"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/infra/deliveryhttp"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"

	jose "github.com/go-jose/go-jose/v4"
	"go.gh.ink/toolbox/xfmt"
)

type logoutJob struct {
	ID                                      int64
	SID, Subject, ClientID, Endpoint, Lease string
	Version                                 int64
	Attempts                                int
}

// signLogout 签署依赖方注销令牌
func (s *Storage) signLogout(j *logoutJob, now time.Time) (string, error) {
	state := s.keys.Load()

	if state == nil {
		return "", apperrors.ErrLogoutSigningUnavailable
	}

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: state.signer.key},
		(&jose.SignerOptions{}).WithType("logout+jwt").WithHeader("kid", state.signer.id))

	if err != nil {
		return "", err
	}

	// 用当前签名密钥签发退出事件，令牌中的受众和会话标识指定应处理它的应用
	raw, err := json.Marshal(map[string]any{
		"iss": config.Get().URLs.API, "sub": j.Subject, "aud": j.ClientID,
		"iat": now.Unix(), "exp": now.Add(2 * time.Minute).Unix(), "jti": security.Token(), "sid": j.SID,
		"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
	})

	if err != nil {
		return "", err
	}

	signed, err := signer.Sign(raw)

	if err != nil {
		return "", err
	}

	return signed.CompactSerialize()
}

// deliverLogout 发送带有签名的安全回传注销通知
func (s *Storage) deliverLogout(ctx context.Context, j *logoutJob, client *http.Client) (state, result string) {
	current, err := database.ForContext(ctx).Context(ctx).Table("oidc_clients").
		Where("id=? AND logout_version=? AND backchannel_logout_uri=?", j.ClientID, j.Version, j.Endpoint).Exist()

	if err != nil {
		return "pending", "database"
	}
	// 不要跟随排队的通知到一个新配置的目的地
	if !current {
		return "cancelled", "configuration_changed"
	}

	if !connector.ValidURL(j.Endpoint) {
		return "failed", "invalid_endpoint"
	}

	token, err := s.signLogout(j, time.Now())

	if err != nil {
		return "pending", "signing"
	}

	body := url.Values{"logout_token": {token}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, j.Endpoint, strings.NewReader(body))

	if err != nil {
		return "failed", "invalid_endpoint"
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)

	if err != nil {
		return "pending", "network"
	}
	// 不要读取或保留响应体：RP 响应是不可信的数据
	resp.Body.Close()
	result = xfmt.Sprintf("http_%d", resp.StatusCode)

	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent {
		return "delivered", result
	}

	if resp.StatusCode == 408 || resp.StatusCode == 429 || resp.StatusCode >= 500 {
		return "pending", result
	}

	return "failed", result
}

// DrainLogout 处理有限批次的受信任方注销请求
func DrainLogout(ctx context.Context) error {
	if S == nil {
		return nil
	}

	return S.drainLogout(ctx, deliveryhttp.Client())
}
