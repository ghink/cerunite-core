package browserauth

import (
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"

	"github.com/gofiber/fiber/v3"
)

// authenticationResponse 传递一个待处理的质询或已确认的浏览器会话
func authenticationResponse(c fiber.Ctx, result auth.AuthenticationResult, err error) error {
	if err != nil {
		return err
	}
	switch {
	case result.MFAChallengeID != "":
		return c.JSON(fiber.Map{"mfa_required": true, "challenge_id": result.MFAChallengeID})
	case result.PasswordChangeChallengeID != "":
		c.Set("Cache-Control", "no-store")
		return c.JSON(fiber.Map{"password_change_required": true, "challenge_id": result.PasswordChangeChallengeID})
	default:
		browsertransport.SetSession(c, result.Session, result.Token)
		return sessionResponse(c, result.User, result.Session)
	}
}

// sessionResponse 渲染公共账号和已认证的会话元数据
func sessionResponse(c fiber.Ctx, user *model.User, session *model.Session) error {
	return c.JSON(fiber.Map{"user": user.Public(), "csrf_token": session.CSRF, "session": auth.PublicSession(session)})
}
