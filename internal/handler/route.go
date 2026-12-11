// Package handler 注册 HTTP 路由并应用传输层边界
package handler

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/handler/adminapi"
	"git.ghink.net/ghink/cerunite-core/internal/handler/browserauth"
	"git.ghink.net/ghink/cerunite-core/internal/handler/managementapi"
	"git.ghink.net/ghink/cerunite-core/internal/handler/middleware"
	"git.ghink.net/ghink/cerunite-core/internal/handler/nativeauth"
	"git.ghink.net/ghink/cerunite-core/internal/handler/personalapi"
	"git.ghink.net/ghink/cerunite-core/internal/handler/platformauth"
	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	adminsvc "git.ghink.net/ghink/cerunite-core/internal/service/admin"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"
	oidcsvc "git.ghink.net/ghink/cerunite-core/internal/service/oidc"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"
	"github.com/gofiber/fiber/v3"
)

// Register 按中间件顺序注册应用路由
func Register(app *fiber.App) {
	registerManagement(app)
	registerNativeRoutes(app)
	api := app.Group(browserAPIPath)
	registerAuthenticationRoutes(api)
	registerAccountRoutes(api)
	registerInteractionRoutes(api)
	registerElevationRoutes(api)
	registerAdministratorRoutes(api)
	api.Use(func(c fiber.Ctx) error { return apperrors.ErrResourceNotFound })
	registerProtocolRoutes(app)
}

// registerNativeRoutes 注册媒体、个人和原生平台路由
func registerNativeRoutes(app *fiber.App) {
	app.Get("/media/avatars/:id", publicAvatar)
	personalAPI := app.Group(personalAPIPath, personalapi.Boundary)
	personalAPI.Get("/me", personalapi.Me)
	personalAPI.Get("/sessions", personalapi.Sessions)
	personalAPI.Delete("/sessions/:id", personalapi.RevokeSession)
	personalAPI.Get("/apps", personalapi.Apps)
	personalAPI.Delete("/apps/:id", personalapi.RevokeApp)
	personalAPI.Use(func(c fiber.Ctx) error { return apperrors.ErrResourceNotFound })
	native := nativeauth.New(oidcsvc.BeginNativeLogin, oidcsvc.PollNativeLogin, oidcsvc.CancelNativeLogin, oidcsvc.AssociateNativeLogin)
	nativeRoutes := app.Group(nativeAPIPath)

	// 小程序登录使用原生请求校验，个人令牌接口沿用独立的鉴权入口
	nativeRoutes.Post("/login", nativeauth.Guard, native.Begin)
	nativeRoutes.Post("/result", nativeauth.Guard, native.Result)
	nativeRoutes.Post("/interaction", nativeauth.Guard, native.Associate)
	nativeRoutes.Post("/cancel", nativeauth.Guard, native.Cancel)
	app.Get("/platforms/wechat/events", platformauth.WechatCallback)
	app.Post("/platforms/wechat/events", platformauth.WechatCallback)
	platform := platformauth.New(prepareWechatLaunch, receivePlatformGrant)
	app.Get("/platforms/wechat/launch", platform.WechatLaunch)
	app.Get("/platforms/:platform/return", platform.PlatformReturn)
	app.Get("/platforms/authorization/:result", platformauth.PlatformReturnPage)
}

// prepareWechatLaunch 为已验证的浏览器启动选择数据库
func prepareWechatLaunch(ctx context.Context, state, returnURL string) (identity.WechatDelegationLaunch, error) {
	return adminsvc.NewPlatformDelegation(database.ForContext(ctx)).PrepareWechatLaunch(ctx, state, returnURL)
}

// receivePlatformGrant 为委托提供方的回调选择数据库
func receivePlatformGrant(ctx context.Context, input identity.DelegatedPlatformGrant) (identity.DelegationSubject, error) {
	return adminsvc.NewPlatformDelegation(database.ForContext(ctx)).ReceivePlatformGrant(ctx, input)
}

// registerAuthenticationRoutes 注册公共配置和浏览器身份验证路由
func registerAuthenticationRoutes(api fiber.Router) {
	api.Get("/public/config", publicConfiguration)
	browserAuth := api.Group(browserAuthRouteGroup)
	browserAuth.Get(sessionRoute, browserauth.Session)
	api.Post("/device/claim", browserauth.DeviceClaim)
	api.Get("/device/interaction/:id", browserauth.DeviceInteraction)
	api.Post("/device/interaction/:id", middleware.RequireAccount, middleware.RequireOriginal, browserauth.DeviceDecide)

	// 发送验证码和登录链接前，分别应用对应该操作的人机校验
	browserAuth.Post("/code", browserauth.Captcha("send_code"), browserauth.Source, browserauth.Code)
	browserAuth.Post("/register", browserauth.Register)
	browserAuth.Post("/login", browserauth.Captcha("login"), browserauth.Source, browserauth.Login)
	browserAuth.Post("/link", browserauth.Captcha("send_link"), browserauth.Source, browserauth.RequestLink)
	browserAuth.Post("/link/inspect", browserauth.InspectLink)
	browserAuth.Post("/link/complete", browserauth.CompleteLink)
	browserAuth.Post("/password/complete", browserauth.CompletePasswordChange)
	browserAuth.Post("/code/login", browserauth.CodeLogin)
	browserAuth.Post("/mfa", browserauth.MFA)
	browserAuth.Post("/reset", browserauth.Reset)
	browserAuth.Post("/passkey/begin", browserauth.PasskeyBegin)
	browserAuth.Post("/passkey/finish", browserauth.PasskeyFinish)
	browserAuth.Post("/logout", middleware.RequireSession, browserauth.Logout)
	browserAuth.Post("/reauth", middleware.RequireSession, browserauth.Reauth)
	browserAuth.Post("/reauth/code", middleware.RequireSession, browserauth.ReauthenticationCode)
}

// registerAccountRoutes 注册受保护账号路由
func registerAccountRoutes(api fiber.Router) {
	ac := api.Group(accountRouteGroup, middleware.RequireAccount)
	ac.Get("/personal-tokens", browserauth.AccountPersonalTokens)
	ac.Post("/personal-tokens", middleware.RequireRecent, browserauth.CreateAccountPersonalToken)
	ac.Post("/personal-tokens/:id/rotate", middleware.RequireRecent, browserauth.RotateAccountPersonalToken)
	ac.Delete("/personal-tokens/:id", middleware.RequireRecent, browserauth.RevokeAccountPersonalToken)
	ac.Patch("/profile", browserauth.AccountProfile)
	ac.Post(accountAvatarRoute, browserauth.UploadAccountAvatar)
	ac.Delete(accountAvatarRoute, browserauth.RemoveAccountAvatar)
	ac.Post("/password", middleware.RequireOriginal, middleware.RequireRecent, browserauth.AccountPassword)
	ac.Post("/recovery-codes", middleware.RequireRecent, middleware.RequireOriginal, browserauth.AccountRecoveryCodes)
	ac.Get("/deletion-request", browserauth.AccountDeletionRequest)
	ac.Post("/deletion-request", middleware.RequireRecent, middleware.RequireOriginal, browserauth.SubmitAccountDeletion)
	ac.Post("/deletion-request/:id/withdraw", browserauth.WithdrawAccountDeletion)

	ac.Get("/sessions", browserauth.AccountSessions)
	ac.Delete("/sessions/:id", browserauth.RevokeAccountSession)
	ac.Post("/logout-all", browserauth.LogoutAllAccountSessions)
	ac.Post("/contact/code", middleware.RequireOriginal, middleware.RequireRecent, browserauth.AccountContactCode)
	ac.Post("/contact", middleware.RequireOriginal, middleware.RequireRecent, browserauth.AccountContact)

	// 变更二次验证和通行密钥时，路由还会检查是否为本人以及是否刚完成认证
	ac.Post("/totp/begin", middleware.RequireOriginal, middleware.RequireRecent, browserauth.BeginAccountTOTP)
	ac.Post("/totp/confirm", middleware.RequireOriginal, middleware.RequireRecent, browserauth.ConfirmAccountTOTP)
	ac.Post("/totp/disable", middleware.RequireOriginal, middleware.RequireRecent, browserauth.DisableAccountTOTP)

	ac.Get("/passkeys", browserauth.AccountPasskeys)
	ac.Post("/passkeys/begin", middleware.RequireOriginal, middleware.RequireRecent, browserauth.BeginAccountPasskey)
	ac.Post("/passkeys/finish", middleware.RequireOriginal, middleware.RequireRecent, browserauth.FinishAccountPasskey)
	ac.Delete("/passkeys/:id", middleware.RequireOriginal, middleware.RequireRecent, browserauth.DeleteAccountPasskey)
	ac.Get("/identities", browserauth.AccountIdentities)
	ac.Delete("/identities/:id", middleware.RequireRecent, browserauth.UnlinkAccountIdentity)
	ac.Get("/apps", browserauth.Apps)
	ac.Delete("/apps/:id", browserauth.RevokeApp)
}

// registerInteractionRoutes 注册浏览器授权同意并路由交互操作
func registerInteractionRoutes(api fiber.Router) {
	api.Get("/oidc/interaction/:id", browserauth.Interaction)
	api.Post("/oidc/interaction/:id", middleware.RequireAccount, browserauth.Decide)
}

// registerElevationRoutes 注册管理员身份验证路由
func registerElevationRoutes(api fiber.Router) {
	step := api.Group(administratorAuthRouteGroup, browsertransport.AdminAudience)
	step.Get(sessionRoute, middleware.RequireAdmin, browserauth.Session)
	step.Post("/elevate", middleware.RequireElevation, browserauth.ElevateRecent)
	step.Post("/totp", middleware.RequireElevation, browserauth.ElevateTOTP)
	step.Post("/passkey/begin", middleware.RequireElevation, browserauth.ElevatePasskeyBegin)
	step.Post("/passkey/finish", middleware.RequireElevation, browserauth.ElevatePasskeyFinish)
	step.Post("/logout", middleware.RequireAdmin, browserauth.Logout)
	step.Post("/reauth", middleware.RequireAdmin, browserauth.Reauth)
	step.Post("/reauth/code", middleware.RequireAdmin, browserauth.ReauthenticationCode)
}

// registerAdministratorRoutes 注册管理员凭据和集成路由
func registerAdministratorRoutes(api fiber.Router) {
	ad := api.Group(administratorRouteGroup, browsertransport.AdminAudience, middleware.RequireAdmin)
	ad.Get("/management-credentials", managementapi.ListCredentials)
	ad.Post("/management-credentials", middleware.RequireRecent, managementapi.CreateCredential)
	ad.Post("/management-credentials/:id/rotate", middleware.RequireRecent, managementapi.RotateCredential)
	ad.Delete("/management-credentials/:id", middleware.RequireRecent, managementapi.RevokeCredential)
	ad.Get("/stats", adminapi.Stats)
	ad.Get("/mini-programs", adminapi.Connections)
	ad.Post("/mini-programs", middleware.RequireRecent, adminapi.CreateConnection)
	ad.Post("/mini-programs/:id/authorize", middleware.RequireRecent, adminapi.AuthoriseConnection)
	ad.Post("/mini-programs/:id/activate", middleware.RequireRecent, adminapi.ActivateConnection)
	ad.Post("/mini-programs/:id/disconnect", middleware.RequireRecent, adminapi.DisconnectConnection)
	ad.Delete("/mini-programs/:id", middleware.RequireRecent, adminapi.DeletePendingConnection)

	ad.Get("/signing-keys", adminapi.SigningKeys)
	ad.Post("/signing-keys/reload", middleware.RequireRecent, adminapi.ReloadSigningKeys)
	ad.Get("/invitations", adminapi.PendingInvitations)
	ad.Post("/invitations", middleware.RequireRecent, adminapi.Invite)
	ad.Delete("/invitations/:id", middleware.RequireRecent, adminapi.RevokeInvitation)
	ad.Post("/users/:uid/password-link", middleware.RequireRecent, adminapi.PasswordLink)
	ad.Get("/platforms", adminapi.Platforms)

	// 平台和连接器的写入操作要求近期认证
	ad.Post("/platforms", middleware.RequireRecent, adminapi.SavePlatform)
	ad.Patch("/platforms/:id", middleware.RequireRecent, adminapi.SavePlatform)
	ad.Delete("/platforms/:id", middleware.RequireRecent, adminapi.DeletePlatform)

	ad.Get("/connectors", adminapi.Connectors)
	ad.Post("/connectors", middleware.RequireRecent, adminapi.SaveConnector)
	ad.Patch("/connectors/:id", middleware.RequireRecent, adminapi.SaveConnector)
	ad.Delete("/connectors/:id", middleware.RequireRecent, adminapi.DeleteConnector)
	ad.Post("/connectors/:id/test", middleware.RequireRecent, adminapi.TestWebhook)
	ad.Get("/deliveries", adminapi.Deliveries)
	ad.Post("/deliveries/:id/retry", middleware.RequireRecent, adminapi.RetryDelivery)
	ad.Post("/notifications/test", middleware.RequireRecent, adminapi.TestNotification)
	ad.Post("/notifications/sms/test", middleware.RequireRecent, adminapi.TestSMSNotification)
	registerAdministratorResources(ad)
}

// registerAdministratorResources 注册管理员设置、用户和应用路由
func registerAdministratorResources(ad fiber.Router) {
	ad.Get("/settings", adminapi.Settings)
	ad.Get("/dynamic-clients", adminapi.DynamicClients)
	ad.Patch("/dynamic-clients/:id", middleware.RequireRecent, adminapi.UpdateDynamicClient)
	ad.Delete("/dynamic-clients/:id", middleware.RequireRecent, adminapi.DeleteDynamicClient)
	ad.Patch("/settings", middleware.RequireRecent, adminapi.UpdateSettings)
	ad.Post("/security/unlock", middleware.RequireRecent, adminapi.UnlockIdentifier)
	ad.Get("/users/:uid/lockout", adminapi.UserLockout)

	ad.Get("/users", adminapi.Users)
	ad.Get("/deletion-requests", adminapi.DeletionRequests)
	ad.Post("/users/:uid/deletion-requests/:id/review", middleware.RequireRecent, adminapi.ReviewDeletionRequest)
	ad.Post("/users", middleware.RequireRecent, adminapi.CreateUser)
	ad.Get("/users/:uid", adminapi.UserDetail)
	registerAdministratorUserInventories(ad)
	ad.Post(administratorAvatarRoute, middleware.RequireRecent, adminapi.UserAvatarUpload)
	ad.Delete(administratorAvatarRoute, middleware.RequireRecent, adminapi.UserAvatarRemove)
	ad.Get("/users/:uid/audit", adminapi.UserAudit)
	ad.Get("/users/:uid/impersonations", adminapi.ImpersonationTickets)
	ad.Post("/users/:uid/impersonations", middleware.RequireRecent, adminapi.CreateImpersonationTicket)
	ad.Delete("/users/:uid/impersonations/:id", middleware.RequireRecent, adminapi.RevokeImpersonationTicket)
	ad.Delete("/users/:uid", middleware.RequireRecent, adminapi.DeleteUser)
	ad.Post("/users/:uid/temporary-password", middleware.RequireRecent, adminapi.SetTemporaryPassword)
	ad.Delete("/users/:uid/temporary-password", middleware.RequireRecent, adminapi.RevokeTemporaryPassword)

	ad.Post("/users/:uid/totp-pause", middleware.RequireRecent, adminapi.PauseUserTOTP)
	ad.Delete("/users/:uid/totp-pause", middleware.RequireRecent, adminapi.ResumeUserTOTP)
	ad.Post("/users/:uid/password", middleware.RequireRecent, adminapi.UserPassword)
	ad.Post("/users/:uid/logout-all", middleware.RequireRecent, adminapi.UserLogout)
	ad.Delete("/users/:uid/identities/:id", middleware.RequireRecent, adminapi.UserIdentityDelete)
	ad.Delete("/users/:uid/sessions/:id", middleware.RequireRecent, adminapi.UserSessionDelete)
	ad.Delete("/users/:uid/apps/:id", middleware.RequireRecent, adminapi.UserAppDelete)
	ad.Delete("/users/:uid/factors/:kind", middleware.RequireRecent, adminapi.UserFactorDelete)
	ad.Delete("/users/:uid/factors/:kind/:id", middleware.RequireRecent, adminapi.UserFactorDelete)
	ad.Patch("/users/:uid", middleware.RequireRecent, adminapi.UserUpdate)

	// 注册应用管理及其审计视图
	ad.Get("/clients", adminapi.Clients)
	ad.Get("/clients/:id/mini-programs", adminapi.ClientMiniPrograms)
	ad.Post("/clients/:id/mini-programs/direct", middleware.RequireRecent, adminapi.SaveDirectMini)
	ad.Get("/clients/:id", adminapi.ClientDetail)
	ad.Get("/clients/:id/logout-deliveries", adminapi.ClientLogoutDeliveries)
	ad.Post("/clients", middleware.RequireRecent, adminapi.CreateClient)
	ad.Patch("/clients/:id", middleware.RequireRecent, adminapi.UpdateClient)
	ad.Post("/clients/:id/rotate-secret", middleware.RequireRecent, adminapi.RotateClientSecret)
	ad.Delete("/clients/:id", middleware.RequireRecent, adminapi.DeleteClient)
	ad.Get("/audit", adminapi.Audit)
	ad.Get("/audit/events", adminapi.AuditEvents)
	ad.Get("/audit/export", middleware.RequireRecent, adminapi.AuditExport)
	ad.Get("/audit/:id", adminapi.AuditDetail)
}

// registerAdministratorUserInventories 注册分页管理员对账号访问的读取权限
func registerAdministratorUserInventories(ad fiber.Router) {
	ad.Get("/users/:uid/sessions", adminapi.UserSessions)
	ad.Get("/users/:uid/apps", adminapi.UserApplications)
	ad.Get("/users/:uid/identities", adminapi.UserIdentities)
}

// issuerProtocolPaths 列出与签发方连接的路由
var issuerProtocolPaths = [...]string{
	"/authorize",
	"/authorize/callback",
	"/oauth/token",
	"/userinfo",
	"/oauth/introspect",
	"/revoke",
	"/end_session",
	"/device_authorization",
	"/keys",
}

// limitIssuerAddress 在分配任何浏览器或授权状态之前，限制签发方的流量
func limitIssuerAddress(c fiber.Ctx) error {
	allowed, err := cache.Allow(c.Context(), "protocol-ip", c.IP(), 240, time.Minute)
	if err != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrOAuthServiceUnavailable, err), "oidc.protocol.limit")
	}
	if !allowed {
		return apperrors.WithRetryAfter(apperrors.ErrRequestRateLimited, time.Minute)
	}
	return c.Next()
}

// registerProtocolRoutes 注册 OIDC 协议路由及其地址配额
func registerProtocolRoutes(app *fiber.App) {
	app.Get("/logout/complete", browserauth.CompleteLogout)
	app.Get("/oidc/resume", limitIssuerAddress, browserauth.Resume)
	app.Get("/oidc/deny", limitIssuerAddress, browserauth.Deny)
	app.Get(issuerDiscoveryPath, limitIssuerAddress, browserauth.Discovery)
	bridge := bridgeIssuer(oidcsvc.Handler())

	// protocolBridge 将请求适配到签发方协议处理程序
	protocolBridge := func(c fiber.Ctx) error {
		// 只有授权导航会创建绑定 Cookie；令牌端点则保持与 Cookie 无关
		binding := browsertransport.Binding(c)

		if c.Path() == "/authorize" || c.Path() == "/end_session" {
			binding = browsertransport.EnsureBinding(c)
		}

		ctx := oidcsvc.WithClientAddress(c.Context(), c.IP())
		c.SetContext(oidcsvc.WithBrowser(ctx, nil, nil, binding))
		err := bridge(c)
		if err == nil && c.Path() == "/keys" && c.Response().StatusCode() == fiber.StatusOK {
			c.Append("Access-Control-Expose-Headers", "Age", "Date")
		}
		return err
	}

	for _, path := range issuerProtocolPaths {
		app.All(path, limitIssuerAddress, protocolBridge)
	}

	app.Use(func(c fiber.Ctx) error { return apperrors.ErrResourceNotFound })
}

// publicConfiguration 返回公共策略和一致的连接器能力快照
func publicConfiguration(c fiber.Ctx) error {
	c.Set("Cache-Control", "no-store")
	cfg := config.Get()
	p, err := policy.Get(c.Context())

	if err != nil {
		return err
	}

	capabilities, err := connector.PublicCapabilities(c.Context(), "")

	if err != nil {
		return err
	}

	var publicCaptcha any

	if captcha := capabilities.Captcha; captcha != nil {
		publicCaptcha = fiber.Map{"provider": captcha.Provider, "public_key": captcha.PublicKey}
	}

	// 返回公共展示和登录功能，无需设置私有连接器
	return c.JSON(
		fiber.Map{
			"message_delivery":      capabilities.MessageDelivery,
			"avatar_upload_enabled": capabilities.AvatarUploadEnabled,
			"registration":          p.Registration,
			"login_preference":      p.LoginPreference,
			"email_enabled":         capabilities.MessageDelivery["email"]["login"],
			"sms_enabled":           capabilities.MessageDelivery["sms"]["login"],
			"account_url":           cfg.URLs.Account,

			"brand_name":           p.BrandName,
			"brand_name_i18n":      p.BrandNameI18n,
			"brand_tagline_i18n":   p.BrandTaglineI18n,
			"brand_logo_url":       p.BrandLogoURL,
			"brand_logo_light_url": p.BrandLogoLightURL,
			"brand_favicon_url":    p.BrandFaviconURL,
			"brand_tagline":        p.BrandTagline,
			"terms_url":            p.TermsURL,
			"privacy_url":          p.PrivacyURL,
			"password_min_length":  p.MinLength,
			"default_locale":       p.DefaultLocale,
			"captcha":              publicCaptcha,
		},
	)
}
