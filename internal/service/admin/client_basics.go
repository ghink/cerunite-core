package admin

import (
	"slices"
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"go.gh.ink/toolbox/data"
)

// clientProfile 应用该应用类别并识别不兼容的身份验证配置
func clientProfile(req *ApplicationInput, client *model.Client) error {
	if req.ApplicationType != nil {
		client.ApplicationType = *req.ApplicationType
	}

	// 未指定应用类型时按客户端保密性补默认值，显式设置也要满足相同的对应关系
	if client.ApplicationType == "" {
		client.ApplicationType = "spa"

		if client.Kind == "confidential" {
			client.ApplicationType = "traditional_web"
		}
	}

	if !validApplicationType(client.ApplicationType) {
		return apperrors.WithField(apperrors.ErrFieldChoice, "application_type")
	}

	if (client.ApplicationType == "traditional_web") != (client.Kind == "confidential") {
		return apperrors.WithField(apperrors.ErrFieldIncompatible, "application_type")
	}

	return nil
}

// validApplicationType 检查已注册的应用类别
func validApplicationType(value string) bool {
	return slices.Contains([]string{"traditional_web", "spa", "native", "wechat_mini", "alipay_mini"}, value)
}

// clientBasics 应用提供的字段并验证完整的有效注册信息
func clientBasics(req *ApplicationInput, client *model.Client, development bool) error {
	if req.Name != nil {
		client.Name = strings.TrimSpace(*req.Name)
	}

	if req.Kind != nil {
		client.Kind = *req.Kind
	}

	if req.Redirects != nil {
		client.Redirects = req.Redirects
	}

	if req.LogoutRedirects != nil {
		client.LogoutRedirects = req.LogoutRedirects
	}

	if req.Disabled != nil {
		client.Disabled = *req.Disabled
	}

	// 在为合并后的回调选择传输策略之前，先验证标量字段
	if err := fieldText("name", client.Name, 1, 80); err != nil {
		return err
	}

	if client.Kind != "public" && client.Kind != "confidential" {
		return apperrors.WithField(apperrors.ErrFieldChoice, "kind")
	}

	client.Redirects = data.MakeSliceNotNil(client.Redirects)
	client.LogoutRedirects = data.MakeSliceNotNil(client.LogoutRedirects)

	category := client.ApplicationType

	if req.ApplicationType != nil {
		category = *req.ApplicationType
	}

	native := client.Kind == "public" && category == "native"

	if err := validateClientURLs("redirect_uris", client.Redirects, client.Kind != "public", native, development); err != nil {
		return err
	}

	return validateClientURLs("post_logout_redirect_uris", client.LogoutRedirects, false, native, development)
}
