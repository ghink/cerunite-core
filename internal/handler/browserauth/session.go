package browserauth

import (
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"

	"git.ghink.net/ghink/cerunite-core/internal/transport/httprequest"

	"github.com/gofiber/fiber/v3"
)

// Session 返回当前浏览器会话和 CSRF 令牌
func Session(c fiber.Ctx) error {
	browsertransport.EnsureBinding(c)
	audience := auth.BrowserAudience(c.Context())
	session, user, err := auth.SessionFromRequest(c.Context(), c.Cookies(auth.CookieName(audience)), audience)
	if err != nil {
		return auth.SessionFailure(err, apperrors.ErrAuthenticationRequired, "auth.session")
	}
	return sessionResponse(c, user, session)
}

// Logout 在清除当前浏览器的 Cookie 之前，撤销当前的会话
func Logout(c fiber.Ctx) error {
	logoutURL, err := auth.RevokeBrowserSession(c.Context(), c.Cookies(auth.CookieName("admin")), browsertransport.Authentication(c))
	if err != nil {
		return err
	}
	browsertransport.ClearLogoutSessions(c)
	return c.JSON(fiber.Map{"ok": true, "logout_url": logoutURL})
}

// ReauthenticationCode 为活跃账号或管理员会话颁发联系人代码
func ReauthenticationCode(c fiber.Ctx) error {
	session, user := auth.CurrentBrowserAuthority(c.Context())
	if session == nil || user == nil || session.Audience != "account" && session.Audience != "admin" {
		return apperrors.ErrAuthenticationRequired
	}
	var input struct {
		Channel string `json:"channel"`
	}
	if len(c.Body()) > 0 {
		if err := bind(c, &input); err != nil {
			return err
		}
	}
	id, channel, err := auth.SendReauthenticationCode(c.Context(), input.Channel, browsertransport.Authentication(c))
	if err != nil {
		return err
	}
	return c.JSON(fiber.Map{"challenge_id": id, "channel": channel})
}

// reauthenticationResult 携带更新后的浏览器会话的新鲜 CSRF 令牌
type reauthenticationResult struct {
	OK        bool   `json:"ok"`
	CSRFToken string `json:"csrf_token"`
}

// Reauth 重新激活活跃浏览器的会话，并传递已提交的替换凭据
func Reauth(c fiber.Ctx) error {
	var input struct {
		Password    string `json:"password"`
		Code        string `json:"code"`
		ChallengeID string `json:"challenge_id"`
		ContactCode string `json:"contact_code"`
	}
	if err := httprequest.BindJSON(c, &input); err != nil {
		return apperrors.WithContext(err, "account.bind")
	}
	credentials := auth.Reauthentication{Password: input.Password, Code: input.Code, ChallengeID: input.ChallengeID, ContactCode: input.ContactCode}
	current, user := auth.CurrentBrowserAuthority(c.Context())
	session, token, err := auth.Reauthenticate(c.Context(), credentials, browsertransport.Authentication(c), current, user)
	if err != nil {
		return err
	}

	// 只有重新认证成功才更新浏览器的会话凭据
	browsertransport.SetSession(c, session, token)
	c.Set("Cache-Control", "no-store")
	return c.JSON(reauthenticationResult{OK: true, CSRFToken: session.CSRF})
}
