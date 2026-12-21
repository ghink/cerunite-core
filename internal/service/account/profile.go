package account

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/validate"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	authsvc "git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/service/media"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"go.gh.ink/toolbox/data"
	"go.gh.ink/toolbox/pointer"
	"xorm.io/xorm"
)

// ProfileInput 包含明确要求的账号资料更改
type ProfileInput struct {
	// ExpectedUpdatedAt 选择调用者编辑的账号资料版本
	ExpectedUpdatedAt *time.Time `json:"expected_updated_at"`
	// DisplayName 提供可选的公开显示名称
	DisplayName *string `json:"display_name"`
	// AvatarURL 提供可选的实例拥有的媒体 URL
	AvatarURL *string `json:"avatar_url"`
	// Username 提供可选的登录名
	Username *string `json:"username"`
	// Profile 提供账号偏好文档
	Profile json.RawMessage `json:"profile"`
}

// profileChange 携带已验证的字段和用户名撤销要求
type profileChange struct {
	user              model.User
	columns           []string
	usernameChanged   bool
	expectedUpdatedAt *time.Time
}

// prepareProfile 验证并仅选择请求中提供的字段
func prepareProfile(req ProfileInput, u *model.User, s *model.Session, origin string) (*profileChange, error) {
	updated := *u
	cols := []string{}

	if req.DisplayName != nil {
		cols = append(cols, "display_name")
		updated.DisplayName = strings.TrimSpace(*req.DisplayName)

		if !validate.DisplayName(updated.DisplayName, false) {
			return nil, apperrors.ErrDisplayNameInvalid
		}
	}
	// 验证提供的媒体和个人资料值，无需替换省略的字段
	if req.AvatarURL != nil {
		updated.AvatarURL = strings.TrimSpace(*req.AvatarURL)
		if updated.AvatarURL == "" || localProfileAvatar(updated.AvatarURL, origin) {
			cols = append(cols, "avatar_url")
		} else if updated.AvatarURL != u.AvatarURL {
			return nil, apperrors.ErrAvatarURLInvalid
		}
	}

	if req.Profile != nil {
		cols = append(cols, "profile")
		data, err := policy.Profile(req.Profile)

		if err != nil {
			return nil, err
		}

		updated.Profile = data
	}

	usernameChanged := false

	if req.Username != nil {
		cols = append(cols, "username")
		var err error
		usernameChanged, err = prepareUsername(*req.Username, u, s, &updated)

		if err != nil {
			return nil, err
		}
	}

	return &profileChange{user: updated, columns: cols, usernameChanged: usernameChanged, expectedUpdatedAt: req.ExpectedUpdatedAt}, nil
}

// localProfileAvatar 仅接受该实例的 API 来源提供的头像资源
func localProfileAvatar(value, origin string) bool {
	if origin == "" {
		return false
	}
	id, found := strings.CutPrefix(value, data.StrConcat(origin, "/media/avatars/"))
	return found && security.ValidResourceID(id)
}

// UpdateProfile 仅验证并持久化提供的账号资料字段
func UpdateProfile(ctx context.Context, engine *xorm.Engine, a Authority, req ProfileInput, origin string) (*model.User, bool, error) {
	change, err := prepareProfile(req, a.User, a.Session, origin)
	if err != nil {
		return nil, false, err
	}
	current, err := persistProfile(ctx, engine, a, change)
	return current, change.usernameChanged, err
}

// prepareUsername 验证请求的用户名及其最新的身份验证要求
func prepareUsername(input string, u *model.User, s *model.Session, updated *model.User) (bool, error) {
	value := strings.TrimSpace(input)

	if value != "" && !policy.ValidUsername(value) {
		return false, apperrors.ErrUsernameInvalid
	}

	usernameChanged := pointer.SafeDeref(u.Username) != value

	// 一个登录名只有在账号持有人亲自进行身份验证的情况下才会发生变化
	if usernameChanged && s.SupportStamp != "" {
		return false, apperrors.ErrOriginalAuthenticationRequired
	}

	if usernameChanged && !authsvc.Recent(s) {
		return false, apperrors.ErrUsernameAuthenticationRequired
	}

	updated.Username = nil

	if value != "" {
		updated.Username = &value
	}

	return usernameChanged, nil
}

// persistProfile 提交选定的个人资料列、条件性撤销及其审计功能
func persistProfile(ctx context.Context, engine *xorm.Engine, a Authority, change *profileChange) (*model.User, error) {
	var current *model.User
	lock := authsvc.LockCurrent
	if change.usernameChanged {
		lock = authsvc.LockRecentAccount
	}
	err := withAccountTx(ctx, engine, a, lock, "account.profile.persist", func(tx *xorm.Session) error {
		var err error
		current, err = updateProfile(ctx, tx, a, change)
		return err
	})
	return current, err
}

// updateProfile 仅应用已更改的字段，并将变更记录在账号下
func updateProfile(ctx context.Context, tx *xorm.Session, a Authority, change *profileChange) (*model.User, error) {
	users := repository.NewUserRepository(tx)
	current, err := users.ByID(a.User.ID)
	if err != nil {
		return nil, err
	}
	if change.expectedUpdatedAt != nil && !change.expectedUpdatedAt.Equal(current.UpdatedAt) {
		return nil, apperrors.WithContext(apperrors.WithResourceID(apperrors.ErrUserProfileChanged, a.User.UID), "account.profile.revision")
	}
	if slices.Contains(change.columns, "avatar_url") && change.user.AvatarURL != "" {
		if err := media.RequireActiveAvatar(tx, current.ID, change.user.AvatarURL); err != nil {
			return nil, err
		}
	}
	columns := changedProfileColumns(current, change)
	if len(columns) == 0 {
		return current, nil
	}

	change.user.UpdatedAt = time.Now().UTC().Truncate(time.Microsecond)
	if !change.user.UpdatedAt.After(current.UpdatedAt) {
		change.user.UpdatedAt = current.UpdatedAt.Add(time.Microsecond)
	}

	if err := repository.UpdateUserProfile(ctx, tx, current, &change.user, append(columns, "updated_at")...); err != nil {
		if _, duplicate := database.UniqueViolation(err); duplicate {
			return nil, apperrors.WithCause(apperrors.ErrUsernameTaken, err)
		}

		return nil, err
	}

	// 在撤销用户名更改的权限之前，请先读取存储的个人资料
	current, err = users.ByID(a.User.ID)

	if err != nil {
		return nil, err
	}

	if change.usernameChanged {
		// 在这次账号变更的事务中一并撤销现有会话、应用授权和个人令牌
		if err := repository.RevokeUser(ctx, tx, a.User); err != nil {
			return nil, err
		}
	}

	if err := repository.WriteAudit(ctx, database.TransactionOf(tx),
		repository.AuditRecord(ctx, a.User.UID, a.User.UID, auditevent.AccountProfileUpdated, a.Address),
	); err != nil {
		return nil, err
	}

	return current, nil
}

// changedProfileColumns 选择与锁定值不同的请求字段
func changedProfileColumns(current *model.User, change *profileChange) []string {
	columns := make([]string, 0, len(change.columns)+1)
	for _, column := range change.columns {
		var different bool

		// 对照保存前后的资料值，只把确实改变的列交给数据库
		switch column {
		case "display_name":
			different = current.DisplayName != change.user.DisplayName
		case "avatar_url":
			different = current.AvatarURL != change.user.AvatarURL
		case "profile":
			different = !reflect.DeepEqual(current.Profile, change.user.Profile)
		case "username":
			different = change.usernameChanged
		}
		if different {
			columns = append(columns, column)
		}
	}
	return columns
}
