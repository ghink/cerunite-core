// Package browserauth 绑定身份验证输入并渲染浏览器身份验证响应
package browserauth

import (
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"

	"git.ghink.net/ghink/cerunite-core/internal/transport/httprequest"

	"github.com/gofiber/fiber/v3"
)

// Login 绑定密码登录，并将验证过的凭证提交给第二因素或会话响应
func Login(c fiber.Ctx) error {
	var input struct {
		Identifier string `json:"identifier"`
		Password   string `json:"password"`
	}
	if err := bind(c, &input); err != nil {
		return err
	}

	// 保留被接受和拒绝的凭据对应的账号审计归属信息
	user, proof, err := auth.AuthenticatePassword(c.Context(), c.IP(), input.Identifier, input.Password)
	if user != nil {
		c.SetContext(repository.WithAuditLoginTarget(c.Context(), user.UID))
	}
	if err != nil {
		return err
	}
	result, err := auth.BeginAuthentication(c.Context(), user, proof, browsertransport.Authentication(c))
	return authenticationResponse(c, result, err)
}

// Reset 使用与浏览器相关的恢复证据来替换密码，并清除当前的 Cookie
func Reset(c fiber.Ctx) error {
	var input challengeInput
	if err := bind(c, &input); err != nil {
		return err
	}
	request := browsertransport.Authentication(c)
	if err := auth.ResetPassword(c.Context(), input.ChallengeID, input.Code, input.Password, input.TOTPCode, request); err != nil {
		return err
	}
	browsertransport.ClearSession(c)
	return c.JSON(fiber.Map{"ok": true})
}

// CompletePasswordChange 替换过期的密码并传递新的会话
func CompletePasswordChange(c fiber.Ctx) error {
	var input struct {
		ChallengeID string `json:"challenge_id"`
		Password    string `json:"password"`
	}
	if err := bind(c, &input); err != nil {
		return err
	}
	result, source, err := auth.ReplaceRequiredPassword(c.Context(), input.ChallengeID, input.Password, browsertransport.Authentication(c))
	if source != nil {
		c.SetContext(auth.WithSourceApplication(c.Context(), *source))
	}
	return authenticationResponse(c, result, err)
}

// bind 使用现有的失败契约解码浏览器身份验证请求
func bind(c fiber.Ctx, input any) error {
	return apperrors.WithContext(httprequest.BindJSON(c, input), "auth.bind")
}
