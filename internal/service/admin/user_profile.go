package admin

import (
	"net/url"
	"path"
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/validate"
	"git.ghink.net/ghink/cerunite-core/internal/protocol/redirect"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/service/media"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"go.gh.ink/json"
	"go.gh.ink/toolbox/data"
	"go.gh.ink/toolbox/pointer"
	"xorm.io/xorm"
)

// applyProfile 验证并应用管理员管理的个人资料更改
func applyProfile(tx *xorm.Session, u *model.User, req UserInput) (bool, error) {
	if req.Username != nil {
		value := strings.TrimSpace(*req.Username)
		if value != "" && !policy.ValidUsername(value) {
			return false, apperrors.ErrUsernameInvalid
		}
		u.Username = nil
		if value != "" {
			u.Username = &value
		}
	}
	if req.Profile != nil {
		data, err := policy.Profile(req.Profile)
		if err != nil {
			return false, err
		}
		u.Profile = data
	}

	// 将联系方式与公开资料分别处理，使身份字段的变更经过专门校验
	contacts, err := applyUserContacts(u, req)
	if err != nil {
		return false, err
	}
	if err := applyUserPresentation(tx, u, req); err != nil {
		return false, err
	}
	return contacts, nil
}

// applyUserContacts 对编辑过的联系人标识符进行标准化处理，并要求验证所有权
func applyUserContacts(u *model.User, req UserInput) (bool, error) {
	contacts := false
	for _, field := range []struct {
		input *string
		dest  **string
		email bool
	}{{req.Email, &u.Email, true}, {req.Phone, &u.Phone, false}} {
		if field.input == nil {
			continue
		}
		value := strings.TrimSpace(*field.input)
		if value != "" {
			normalised, err := auth.NormaliseIdentifier(value)
			if err != nil || strings.Contains(normalised, "@") != field.email {
				return false, apperrors.ErrContactIdentifierInvalid
			}
			value = normalised
		}

		if value != pointer.SafeDeref(*field.dest) {
			contacts = true
			if value == "" {
				*field.dest = nil
			} else {
				*field.dest = &value
			}
		}
	}

	// 需要保留一个联系人和验证变更后的标识符所有权
	if u.Email == nil && u.Phone == nil {
		return false, apperrors.ErrContactRequired
	}
	if contacts && !req.ContactsVerified {
		return false, apperrors.ErrContactOwnershipRequired
	}
	return contacts, nil
}

// applyUserPresentation 验证显示文本、头像位置以及自定义账号数据
func applyUserPresentation(tx *xorm.Session, u *model.User, req UserInput) error {
	if req.DisplayName != nil {
		u.DisplayName = strings.TrimSpace(*req.DisplayName)
		if !validate.DisplayName(u.DisplayName, true) {
			return apperrors.ErrDisplayNameTooLong
		}
	}
	if u.DisplayName == "" {
		u.DisplayName = u.UID
	}

	if req.AvatarURL != nil {
		address := strings.TrimSpace(*req.AvatarURL)
		if managedAvatar(address, config.Get().URLs.API) {
			if err := media.RequireActiveAvatar(tx, u.ID, address); err != nil {
				return err
			}
		} else if address != "" && address != u.AvatarURL && !validate.PublicHTTPSURL(address, 2048) {
			return apperrors.ErrAvatarURLInvalid
		}
		u.AvatarURL = address
	}

	if req.CustomData != nil {
		var data map[string]any

		// 将自定义资料限制为有大小上限的合法 JSON，再写回账号
		if len(req.CustomData) > 16384 || json.Unmarshal(req.CustomData, &data) != nil || data == nil {
			return apperrors.ErrCustomDataInvalid
		}
		u.CustomData = data
	}
	return nil
}

// managedAvatar 识别具有等效 URL 拼写的实例媒体路由
func managedAvatar(address, origin string) bool {
	u, err := url.Parse(address)
	if err != nil || !strings.HasPrefix(data.StrConcat(path.Clean(u.Path), "/"), "/media/avatars/") {
		return false
	}
	source, err := redirect.Origin(address)
	return err == nil && source == origin
}
