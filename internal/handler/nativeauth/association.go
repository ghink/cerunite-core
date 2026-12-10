package nativeauth

import (
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/nativeflow"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httprequest"
	"github.com/gofiber/fiber/v3"
)

// Associate 绑定一个本地账号关联操作，并呈现下一个交互步骤
func (handler Handler) Associate(c fiber.Ctx) error {
	var input struct {
		Handle       string `json:"request_handle"`
		ClientID     string `json:"client_id"`
		Verifier     string `json:"code_verifier"`
		Action       string `json:"action"`
		Identifier   string `json:"identifier,omitempty"`
		CodeID       string `json:"challenge_id,omitempty"`
		Code         string `json:"code,omitempty"`
		Confirmation string `json:"confirmation_token,omitempty"`
	}
	if err := httprequest.LimitedJSON(c, &input, 8192); err != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrRequestInvalid, err), "oidc.native.interaction.bind")
	}

	// 把本次提交与来源地址、设备信息一并传给账号关联流程
	peer := nativeflow.Peer{Address: c.IP(), UserAgent: c.Get("User-Agent")}
	view, err := handler.associate(c.Context(), nativeflow.AssociationInput(input), peer)
	if err != nil {
		return err
	}
	return c.JSON(associationResponse(view))
}

// associationResponse 提供当前步骤可用的凭证和账号信息
func associationResponse(view nativeflow.Association) fiber.Map {
	// 已就绪的登录只需返回完成状态，待处理的交互再附上所需字段
	if view.Status == "ready" {
		return fiber.Map{"status": view.Status}
	}
	response := fiber.Map{
		"status":   view.Status,
		"step":     view.Step,
		"platform": view.Platform,
		"scopes":   view.Scopes,
		"client": fiber.Map{
			"client_id": view.Client.ID, "name": view.Client.Name, "name_i18n": view.Client.NameI18n, "branding": view.Client.Branding,
		},
	}

	if view.Identifier != "" {
		response["identifier"] = view.Identifier
	}
	if view.CodeID != "" {
		response["challenge_id"] = view.CodeID
	}
	if view.Confirmation != "" {
		response["confirmation_token"] = view.Confirmation
	}
	if view.Account != nil {
		response["account"] = fiber.Map{"uid": view.Account.UID, "display_name": view.Account.DisplayName}
	}
	return response
}
