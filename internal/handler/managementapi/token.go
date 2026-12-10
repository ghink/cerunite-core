package managementapi

import (
	"encoding/base64"
	"mime"
	"net/url"
	"slices"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/management"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httprequest"
	"github.com/gofiber/fiber/v3"
)

// ProtocolBodyLimit 限制管理令牌和撤销表单的内容
const ProtocolBodyLimit = 4096

// protocolInput 验证管理令牌请求格式
func protocolInput(c fiber.Ctx, keys ...string) (url.Values, error) {
	if c.Get("Origin") != "" || c.Get("Cookie") != "" {
		return nil, apperrors.WithContext(apperrors.ErrAccessForbidden, "management.protocol_input")
	}
	if len(c.Request().URI().QueryString()) != 0 || len(c.Body()) > ProtocolBodyLimit {
		return nil, apperrors.WithContext(apperrors.ErrRequestInvalid, "management.protocol_input")
	}
	media, _, err := mime.ParseMediaType(c.Get("Content-Type"))
	if err != nil || media != "application/x-www-form-urlencoded" {
		return nil, apperrors.WithContext(apperrors.ErrRequestInvalid, "management.protocol_input")
	}

	// 解析仅限声明的单值协议字段
	values, err := url.ParseQuery(string(c.Body()))
	if err != nil {
		return nil, apperrors.WithContext(apperrors.ErrRequestInvalid, "management.protocol_input")
	}
	for key, vs := range values {
		if !slices.Contains(keys, key) || len(vs) != 1 {
			return nil, apperrors.WithContext(apperrors.ErrRequestInvalid, "management.protocol_input")
		}
	}

	if allowed, err := cache.Allow(c.Context(), "management-auth-ip", c.IP(), 60, time.Minute); err != nil {
		return nil, err
	} else if !allowed {
		return nil, apperrors.ErrRequestRateLimited
	}
	return values, nil
}

// basic 解析管理客户端身份验证凭据
func basic(c fiber.Ctx) (string, string, bool) {
	value := c.Get("Authorization")
	credential, ok := httprequest.AuthorisationValue(value, "Basic")
	if len(value) > 1024 || !ok {
		return "", "", false
	}
	raw, err := base64.StdEncoding.DecodeString(credential)
	if err != nil {
		return "", "", false
	}

	// 分离客户端标识和密钥后分别按表单编码规则解码
	id, secret, ok := strings.Cut(string(raw), ":")
	if !ok {
		return "", "", false
	}
	id, err = url.QueryUnescape(id)
	if err != nil {
		return "", "", false
	}
	secret, err = url.QueryUnescape(secret)
	return id, secret, err == nil
}

// clientAuthentication 为使用场景绑定基础凭据
func clientAuthentication(c fiber.Ctx) management.ClientAuthentication {
	id, secret, ok := basic(c)
	if !ok {
		return management.ClientAuthentication{}
	}
	return management.ClientAuthentication{ID: id, Secret: secret, Address: c.IP()}
}

// Token 生成 OAuth 客户端凭据令牌响应
func Token(c fiber.Ctx) error {
	values, err := protocolInput(c, "grant_type", "scope")
	if err != nil {
		return err
	}
	switch values.Get("grant_type") {
	case "":
		return apperrors.WithContext(apperrors.ErrOAuthInvalidRequest, "management.token")
	case "client_credentials":
	default:
		return apperrors.WithContext(apperrors.ErrOAuthUnsupportedGrantType, "management.token")
	}

	// 管理令牌只接受管理作用域，确认后再交给凭据签发流程
	if scope := values.Get("scope"); scope != "" && scope != "management" {
		return apperrors.WithContext(apperrors.ErrOAuthInvalidScope, "management.token")
	}

	result, err := management.IssueToken(c.Context(), database.ForContext(c.Context()), clientAuthentication(c))
	bindMachineAudit(c, result.CredentialID)
	if err != nil {
		return err
	}
	c.Set("Pragma", "no-cache")
	return c.JSON(fiber.Map{"access_token": result.AccessToken, "token_type": "Bearer", "expires_in": result.ExpiresIn, "scope": "management"})
}

// RevokeToken 验证 OAuth 请求并撤销其凭证
func RevokeToken(c fiber.Ctx) error {
	values, err := protocolInput(c, "token", "token_type_hint")
	if err != nil {
		return err
	}
	token := values.Get("token")
	if len(token) == 0 || len(token) > 512 {
		return apperrors.WithContext(apperrors.ErrOAuthInvalidRequest, "management.revoke_token")
	}
	id, err := management.EndToken(c.Context(), database.ForContext(c.Context()), clientAuthentication(c), token)
	bindMachineAudit(c, id)
	if err != nil {
		return err
	}
	return c.SendStatus(200)
}

// bindMachineAudit 在用例验证通过后，添加凭据归属
func bindMachineAudit(c fiber.Ctx, id string) {
	if id != "" {
		c.SetContext(management.WithMachineAudit(c.Context(), id))
	}
}
