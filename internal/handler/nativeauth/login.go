// Package nativeauth 绑定原生登录请求并渲染其 HTTP 响应
package nativeauth

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/nativeflow"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httprequest"
	"github.com/gofiber/fiber/v3"
)

// Handler 将原生登录操作从其指定的使用场景中实现出来
type Handler struct {
	begin     func(context.Context, nativeflow.BeginInput, nativeflow.Peer) (nativeflow.Started, error)
	poll      func(context.Context, nativeflow.Proof) (nativeflow.Result, error)
	cancel    func(context.Context, nativeflow.Proof, string) error
	associate func(context.Context, nativeflow.AssociationInput, nativeflow.Peer) (nativeflow.Association, error)
}

// New 绑定原生登录和账号关联的使用场景
func New(
	begin func(context.Context, nativeflow.BeginInput, nativeflow.Peer) (nativeflow.Started, error),
	poll func(context.Context, nativeflow.Proof) (nativeflow.Result, error),
	cancel func(context.Context, nativeflow.Proof, string) error,
	associate func(context.Context, nativeflow.AssociationInput, nativeflow.Peer) (nativeflow.Association, error),
) Handler {
	return Handler{begin: begin, poll: poll, cancel: cancel, associate: associate}
}

// Guard 拒绝浏览器来源，并在绑定任何输入之前应用共享的本地地址配额
func Guard(c fiber.Ctx) error {
	c.Set("Cache-Control", "no-store")
	if c.Get("Origin") != "" {
		return apperrors.WithContext(apperrors.ErrAccessForbidden, "oidc.native_guard")
	}
	if allowed, err := cache.Allow(c.Context(), "native-ip", c.IP(), 600, time.Minute); err != nil {
		return err
	} else if !allowed {
		return apperrors.WithRetryAfter(apperrors.ErrRequestRateLimited, time.Minute)
	}
	return c.Next()
}

// Begin 绑定一个原生登录请求，并渲染其处理程序和有效期
func (handler Handler) Begin(c fiber.Ctx) error {
	var input struct {
		ClientID     string   `json:"client_id"`
		ConnectionID string   `json:"connection_id"`
		Code         string   `json:"platform_code"`
		RedirectURI  string   `json:"redirect_uri"`
		Challenge    string   `json:"code_challenge"`
		Nonce        string   `json:"nonce"`
		State        string   `json:"state"`
		Scopes       []string `json:"scopes"`
	}
	if err := httprequest.LimitedJSON(c, &input, 8192); err != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrRequestInvalid, err), "oidc.native.begin.bind")
	}
	peer := nativeflow.Peer{Address: c.IP(), UserAgent: c.Get("User-Agent")}
	result, err := handler.begin(c.Context(), nativeflow.BeginInput(input), peer)
	if err != nil {
		return err
	}

	// 创建登录成功后返回短时请求句柄，后续交互使用该句柄继续
	return c.Status(fiber.StatusCreated).JSON(fiber.Map{"request_handle": result.Handle, "expires_in": result.ExpiresIn, "status": result.Status})
}

// Result 绑定轮询凭证，使字段对当前状态可用
func (handler Handler) Result(c fiber.Ctx) error {
	proof, err := bindProof(c)
	if err != nil {
		return err
	}
	result, err := handler.poll(c.Context(), proof)
	if err != nil {
		return err
	}
	response := fiber.Map{"status": result.Status}
	if result.Status == "complete" {
		response["code"] = result.Code
		response["state"] = result.State
		response["redirect_uri"] = result.RedirectURI
		response["expires_in"] = result.ExpiresIn
	}
	return c.JSON(response)
}

// Cancel 在用例成功之后，绑定取消凭证并返回被拒绝的状态
func (handler Handler) Cancel(c fiber.Ctx) error {
	proof, err := bindProof(c)
	if err != nil {
		return err
	}
	if err := handler.cancel(c.Context(), proof, c.IP()); err != nil {
		return err
	}
	return c.JSON(fiber.Map{"status": "denied"})
}

// bindProof 读取有大小限制的原生凭据请求，原样传递其中的凭据
func bindProof(c fiber.Ctx) (nativeflow.Proof, error) {
	var input struct {
		Handle   string `json:"request_handle"`
		ClientID string `json:"client_id"`
		Verifier string `json:"code_verifier"`
	}
	if err := httprequest.LimitedJSON(c, &input, 8192); err != nil {
		return nativeflow.Proof{}, apperrors.WithContext(apperrors.WithCause(apperrors.ErrRequestInvalid, err), "oidc.native.proof.bind")
	}
	return nativeflow.Proof(input), nil
}
