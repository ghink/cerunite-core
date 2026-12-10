package adminapi

import (
	"git.ghink.net/ghink/cerunite-core/internal/handler/pagehttp"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/admin"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httprequest"
	"github.com/gofiber/fiber/v3"
)

// PendingInvitations 列出请求的活跃邀请页面
func PendingInvitations(c fiber.Ctx) error {
	page, err := pagehttp.Request(c, 25)
	if err != nil {
		return err
	}
	items, total, err := admin.ListPendingInvitations(c.Context(), database.ForContext(c.Context()), page)
	if err != nil {
		return err
	}
	c.Set("Cache-Control", "no-store")
	return c.JSON(pagehttp.Envelope(page, items, total))
}

// RevokeInvitation 撤销待处理的邀请
func RevokeInvitation(c fiber.Ctx) error {
	return ok(c, admin.RevokeInvitation(c.Context(), database.ForContext(c.Context()), authority(c), c.Params("id")))
}

// Invite 绑定新账号邀请的接收方
func Invite(c fiber.Ctx) error {
	var input struct {
		Email       string `json:"email"`
		DisplayName string `json:"display_name"`
	}
	if httprequest.JSONBody(c, &input) != nil {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "admin.invite")
	}
	return queued(c, admin.IssueInvitation(c.Context(), database.ForContext(c.Context()), authority(c), input.Email, input.DisplayName))
}

// PasswordLink 为选定的账号排队发送密码恢复消息
func PasswordLink(c fiber.Ctx) error {
	return queued(c, admin.IssuePasswordLink(c.Context(), database.ForContext(c.Context()), authority(c), c.Params("uid")))
}

// queued 确保消息将异步传递的确认
func queued(c fiber.Ctx, err error) error {
	if err != nil {
		return failure(c, err)
	}
	return c.JSON(fiber.Map{"queued": true})
}

// DeletionRequests 绑定一个状态筛选器和用于账号删除审查的页面
func DeletionRequests(c fiber.Ctx) error {
	page, err := pagehttp.Request(c, 20)
	if err != nil {
		return err
	}
	status := "pending"
	if c.Request().URI().QueryArgs().Has("status") {
		status = c.Query("status")
	}
	items, total, err := admin.ListDeletionRequests(c.Context(), database.ForContext(c.Context()), page, status)
	if err != nil {
		return err
	}
	c.Set("Cache-Control", "no-store")
	return c.JSON(pagehttp.Envelope(page, items, total))
}

// ReviewDeletionRequest 绑定待处理的账号删除请求的决定
func ReviewDeletionRequest(c fiber.Ctx) error {
	var input admin.DeletionReview
	if err := httprequest.JSONBody(c, &input); err != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrDeletionDecisionInvalid, err), "admin.deletion_decision")
	}
	return ok(c, admin.DecideDeletionRequest(c.Context(), database.ForContext(c.Context()), authority(c), c.Params("uid"), c.Params("id"), input))
}
