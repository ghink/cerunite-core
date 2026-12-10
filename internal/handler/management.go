package handler

import (
	"git.ghink.net/ghink/cerunite-core/internal/handler/adminapi"
	"git.ghink.net/ghink/cerunite-core/internal/handler/managementapi"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/management"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// registerManagement 注册固定的管理 API 能力路由
func registerManagement(app *fiber.App) {
	app.Post(managementTokenRoute, managementapi.Token)
	app.Post(managementRevokeRoute, managementapi.RevokeToken)
	api := app.Group(data.StrConcat(managementRouteGroup, "/v1"), managementapi.Boundary)

	// 注册账号目录的读取和修改操作
	api.Get("/users", managementapi.ReadWithQuery("page", "q", "admin", "disabled"), adminapi.Users)
	api.Post("/users", managementapi.Write(management.CreateUser), adminapi.MachineCreateUser)
	api.Get("/users/:uid", managementapi.Read, adminapi.UserDetail)
	api.Get("/users/:uid/sessions", managementapi.ReadWithQuery("page"), adminapi.UserSessions)
	api.Get("/users/:uid/apps", managementapi.ReadWithQuery("page"), adminapi.UserApplications)
	api.Get("/users/:uid/identities", managementapi.ReadWithQuery("page"), adminapi.UserIdentities)

	api.Patch("/users/:uid", managementapi.Write(management.UpdateUser), adminapi.MachineUpdateUser)
	api.Delete("/users/:uid", managementapi.Write(management.DeleteUser), adminapi.DeleteUser)
	api.Post("/users/:uid/password", managementapi.Write(management.ResetUserPassword), adminapi.UserPassword)
	api.Post("/users/:uid/password-link", managementapi.Write(management.SendUserPasswordLink), adminapi.PasswordLink)
	api.Post("/users/:uid/logout-all", managementapi.Write(management.EndUserSessions), adminapi.UserLogout)
	api.Delete("/users/:uid/sessions/:id", managementapi.Write(management.EndUserSession), adminapi.UserSessionDelete)
	api.Delete("/users/:uid/apps/:id", managementapi.Write(management.RevokeUserConsent), adminapi.UserAppDelete)
	removeFactor := managementapi.Write(management.RemoveUserFactor)
	api.Delete("/users/:uid/factors/:kind", removeFactor, adminapi.UserFactorDelete)
	api.Delete("/users/:uid/factors/:kind/:id", removeFactor, adminapi.UserFactorDelete)
	api.Delete("/users/:uid/identities/:id", managementapi.Write(management.UnlinkUserIdentity), adminapi.UserIdentityDelete)
	api.Get("/invitations", managementapi.ReadWithQuery("page"), adminapi.PendingInvitations)
	api.Post("/invitations", managementapi.Write(management.CreateInvitation), adminapi.Invite)
	api.Delete("/invitations/:id", managementapi.Write(management.RevokeInvitation), adminapi.RevokeInvitation)

	api.Get("/clients", managementapi.ReadWithQuery("page", "page_size", "q", "sort", "application_type", "disabled", "allow_impersonation"), adminapi.Clients)
	api.Get("/clients/:id", managementapi.Read, adminapi.ClientDetail)
	api.Get("/dynamic-clients", managementapi.ReadWithQuery("page"), adminapi.DynamicClients)
	api.Patch("/dynamic-clients/:id", managementapi.Write(management.UpdateDynamicClient), adminapi.UpdateDynamicClient)
	api.Delete("/dynamic-clients/:id", managementapi.Write(management.DeleteDynamicClient), adminapi.DeleteDynamicClient)
	api.Post("/clients", managementapi.Write(management.CreateClient), adminapi.MachineCreateClient)
	api.Patch("/clients/:id", managementapi.Write(management.UpdateClient), adminapi.MachineUpdateClient)
	api.Post("/clients/:id/rotate-secret", managementapi.Write(management.RotateClientSecret), adminapi.RotateClientSecret)
	api.Delete("/clients/:id", managementapi.Write(management.DeleteClient), adminapi.DeleteClient)

	api.Get("/connectors",
		managementapi.ReadWithQuery("page", "page_size", "q", "sort", "category", "capability", "enabled", "ids"), adminapi.Connectors,
	)
	api.Get("/mini-programs", managementapi.ReadWithQuery("page", "page_size", "q", "sort", "platform"), adminapi.Connections)
	api.Post("/mini-programs", managementapi.Write(management.CreatePlatformConnection), adminapi.CreateConnection)
	api.Post("/mini-programs/:id/authorize", managementapi.Write(management.StartPlatformAuthorisation), adminapi.AuthoriseConnection)
	api.Post("/mini-programs/:id/activate", managementapi.Write(management.ActivatePlatformConnection), adminapi.ActivateConnection)
	api.Post("/mini-programs/:id/disconnect", managementapi.Write(management.DisconnectPlatformConnection), adminapi.DisconnectConnection)
	api.Delete("/mini-programs/:id", managementapi.Write(management.DeletePlatformConnection), adminapi.DeletePendingConnection)
	app.Use(managementRouteGroup, func(c fiber.Ctx) error { return apperrors.ErrResourceNotFound })
}
