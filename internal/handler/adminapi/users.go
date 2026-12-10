package adminapi

import (
	"context"
	"encoding/json"
	"net/url"

	"git.ghink.net/ghink/cerunite-core/internal/handler/pagehttp"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/infra/geolocation"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/admin"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httprequest"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// CreateUser 绑定浏览器管理员账号创建字段
func CreateUser(c fiber.Ctx) error {
	var input admin.UserInput
	if err := httprequest.JSONBody(c, &input); err != nil {
		return apperrors.WithContext(err, "admin.user.create")
	}
	return createUser(c, input)
}

// MachineCreateUser 从管理 API 中接受共享账号创建字段
func MachineCreateUser(c fiber.Ctx) error {
	input, err := machineUserInput(c, "admin.user.create")
	if err != nil {
		return err
	}
	return createUser(c, input)
}

// createUser 生成已提交的账号及其初始凭据
func createUser(c fiber.Ctx, input admin.UserInput) error {
	user, password, err := admin.CreateAccount(c.Context(), database.ForContext(c.Context()), authority(c), input)
	if err != nil {
		return failure(c, err)
	}
	c.Set("Cache-Control", "no-store")
	return c.JSON(fiber.Map{"user": user, "initial_password": password})
}

// UserUpdate 绑定浏览器管理员账号更改
func UserUpdate(c fiber.Ctx) error {
	var input admin.UserInput
	if err := httprequest.JSONBody(c, &input); err != nil {
		return apperrors.WithContext(err, "admin.user.update")
	}
	return updateUser(c, input)
}

// MachineUpdateUser 接受管理 API 提供的共享账号变更
func MachineUpdateUser(c fiber.Ctx) error {
	input, err := machineUserInput(c, "admin.user.update")
	if err != nil {
		return err
	}
	return updateUser(c, input)
}

// updateUser 写入账号变更记录，并渲染已提交的摘要
func updateUser(c fiber.Ctx, input admin.UserInput) error {
	user, err := admin.ChangeAccount(c.Context(), database.ForContext(c.Context()), authority(c), c.Params("uid"), input)
	if err != nil {
		return failure(c, err)
	}
	return c.JSON(user)
}

// machineUserInput 绑定共享字段并拒绝交互式会员变更
func machineUserInput(c fiber.Ctx, operation string) (admin.UserInput, error) {
	var fields struct {
		admin.UserFields
		Admin json.RawMessage `json:"admin"`
	}
	if err := httprequest.JSONBody(c, &fields); err != nil {
		return admin.UserInput{}, apperrors.WithContext(err, operation)
	}
	if fields.Admin != nil {
		return admin.UserInput{}, apperrors.WithContext(apperrors.ErrAccessForbidden, operation)
	}
	return admin.UserInput{UserFields: fields.UserFields}, nil
}

// UserPassword 重置目标密码并返回其一次性值
func UserPassword(c fiber.Ctx) error {
	password, err := admin.ResetAccountPassword(c.Context(), database.ForContext(c.Context()), authority(c), c.Params("uid"))
	if err != nil {
		return failure(c, err)
	}
	c.Set("Cache-Control", "no-store")
	return c.JSON(fiber.Map{"initial_password": password})
}

// DeleteUser 绑定删除确认并删除选定的账号
func DeleteUser(c fiber.Ctx) error {
	var input struct {
		ConfirmUID string `json:"confirm_uid"`
	}
	if err := httprequest.JSONBody(c, &input); err != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrUserDeletionConfirmation, err), "admin.user.delete.bind")
	}
	return ok(c, admin.DeleteAccount(c.Context(), database.ForContext(c.Context()), authority(c), c.Params("uid"), input.ConfirmUID))
}

// UserLogout 撤销该账号的所有会话
func UserLogout(c fiber.Ctx) error {
	return ok(c, admin.RevokeAccountSessions(c.Context(), database.ForContext(c.Context()), authority(c), c.Params("uid")))
}

// UserSessionDelete 撤销选定的账号会话
func UserSessionDelete(c fiber.Ctx) error {
	return ok(c, admin.RevokeAccountSession(c.Context(), database.ForContext(c.Context()), authority(c), c.Params("uid"), c.Params("id")))
}

// UserAppDelete 撤销所选应用的授权同意
func UserAppDelete(c fiber.Ctx) error {
	id, err := url.PathUnescape(c.Params("id"))
	if err != nil {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "admin.user_app_delete")
	}
	return ok(c, admin.RevokeAccountConsent(c.Context(), database.ForContext(c.Context()), authority(c), c.Params("uid"), id))
}

// UserFactorDelete 移除选定的账号验证因素
func UserFactorDelete(c fiber.Ctx) error {
	return ok(c, admin.RemoveAccountFactor(c.Context(), database.ForContext(c.Context()), authority(c), c.Params("uid"), c.Params("kind"), c.Params("id")))
}

// UserIdentityDelete 分离选定的小程序身份
func UserIdentityDelete(c fiber.Ctx) error {
	return ok(c, admin.UnlinkAccountIdentity(c.Context(), database.ForContext(c.Context()), authority(c), c.Params("uid"), c.Params("id")))
}

// UserDetail 返回选定的账号资料及相关各项资源数量
func UserDetail(c fiber.Ctx) error {
	item, err := admin.ReadAccountDetails(c.Context(), database.ForContext(c.Context()), c.Params("uid"))
	if err != nil {
		return err
	}
	return c.JSON(item)
}

// UserSessions 列出所选账号的活跃会话
func UserSessions(c fiber.Ctx) error {
	return userInventory(c, "admin.user.sessions",
		func(ctx context.Context, engine *xorm.Engine, uid string, page model.Page) (any, int64, error) {
			return admin.ReadAccountSessions(ctx, engine, uid, page, &geolocation.Default)
		})
}

// UserApplications 列出所选账号的应用授权信息
func UserApplications(c fiber.Ctx) error {
	return userInventory(c, "admin.user.apps", admin.ReadAccountApplications)
}

// UserIdentities 列出所选账号的关联平台身份
func UserIdentities(c fiber.Ctx) error {
	return userInventory(c, "admin.user.identities", admin.ReadAccountIdentities)
}

// userInventory 绑定页面并渲染账号清单
func userInventory(c fiber.Ctx, operation string, read func(context.Context, *xorm.Engine, string, model.Page) (any, int64, error)) error {
	if !httprequest.QueryKeys(c, "page") {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, data.StrConcat(operation, ".query"))
	}
	page, err := pagehttp.Request(c, 25)
	if err != nil {
		return apperrors.WithContext(err, data.StrConcat(operation, ".query"))
	}
	items, total, err := read(c.Context(), database.ForContext(c.Context()), c.Params("uid"), page)
	if err != nil {
		return err
	}
	return c.JSON(pagehttp.Envelope(page, items, total))
}

// UserAudit 列出所选账号的审计事件
func UserAudit(c fiber.Ctx) error {
	user, err := admin.ReadAccount(c.Context(), database.ForContext(c.Context()), c.Params("uid"))
	if err != nil {
		return err
	}
	page, err := pagehttp.Request(c, 25)
	if err != nil {
		return err
	}
	items, total, err := admin.ReadAccountAudit(c.Context(), database.ForContext(c.Context()), user.UID, page)
	if err != nil {
		return err
	}
	return c.JSON(pagehttp.Envelope(page, items, total))
}
