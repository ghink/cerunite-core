package admin

import (
	"context"
	stdjson "encoding/json"
	"errors"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"xorm.io/xorm"
)

// UserSummary 公共管理员账号摘要
type UserSummary struct {
	// PublicUser 携带与账号中心共享的个人资料字段
	model.PublicUser
	// LastSignInAt 记录最新的成功登录信息，如果有的话
	LastSignInAt *time.Time `json:"last_sign_in_at"`
	// UpdatedAt 标识当前的个人资料版本
	UpdatedAt time.Time `json:"updated_at"`
	// MustChangePassword 报告由管理员发布的密码，等待替换
	MustChangePassword bool `json:"must_change_password"`
	// RegistrationClientID 标识发起注册的应用
	RegistrationClientID string `json:"registration_client_id"`
}

// summary 构建面向管理员账号摘要
func summary(u model.User) UserSummary {
	return UserSummary{u.Public(), u.LastSignInAt, u.UpdatedAt, u.MustChangePassword, u.RegistrationClientID}
}

// UserFields 保留浏览器和机器客户端都可以编辑的个人资料字段
type UserFields struct {
	// Username 设置可选的登录标识符
	Username *string `json:"username"`
	// Profile 设置结构化用户资料字段
	Profile stdjson.RawMessage `json:"profile"`
	// Email 设置账号电子邮件地址
	Email *string `json:"email"`
	// Phone 设置账号电话号码
	Phone *string `json:"phone"`
	// DisplayName 设置账号显示的默认名称
	DisplayName *string `json:"display_name"`
	// AvatarURL 设置公共账号头像地址
	AvatarURL *string `json:"avatar_url"`
	// CustomData 设置管理员控制的自定义账号数据
	CustomData stdjson.RawMessage `json:"custom_data"`
	// Disabled 决定是否允许账号进行身份验证
	Disabled *bool `json:"disabled"`
	// ExpectedUpdatedAt 拒绝对意外变更的个人资料版本进行更新
	ExpectedUpdatedAt *time.Time `json:"expected_updated_at"`
	// ContactsVerified 确认变更的联系标识符的所有权
	ContactsVerified bool `json:"contacts_verified"`
}

// UserInput 包含交互式管理员会员资格字段
type UserInput struct {
	// UserFields 包含了由两种权限类型共同使用的个人资料字段
	UserFields
	// Admin 为授权的浏览器请求选择管理员成员资格
	Admin *bool `json:"admin"`
}

// userError 识别账号标识符冲突
func userError(err error) error {
	if _, duplicate := database.UniqueViolation(err); duplicate {
		return apperrors.WithCause(apperrors.ErrAccountIdentifierTaken, err)
	}

	return err
}

// ReadAccount 通过公共 UID 选择管理员的目标
func ReadAccount(ctx context.Context, engine *xorm.Engine, uid string) (*model.User, error) {
	if !security.ValidUID(uid) {
		return nil, apperrors.ErrUserNotFound
	}
	tx := engine.Context(ctx)
	defer tx.Close()
	user, err := repository.NewUserRepository(tx).ByUID(uid)
	if errors.Is(err, apperrors.ErrRecordNotFound) {
		return nil, apperrors.ErrUserNotFound
	}
	return user, resourceFailure(err, "admin.user.target.read", uid)
}

// mutateAccount 执行账号变更操作，并记录变更前后的状态
func mutateAccount(
	ctx context.Context,
	engine *xorm.Engine,
	authority accountMutationAuthority,
	event string,
	scope mutationScope,
	action func(*xorm.Session, *model.User, *model.User) error,
) error {
	readyToCommit := false

	// 在提交时保留标识符冲突分类，用于延迟约束
	err := database.Transact(ctx, engine, func(tx *xorm.Session) error {
		err := applyAccountMutation(ctx, tx, authority, event, scope, action)
		readyToCommit = err == nil
		return err
	})
	if readyToCommit {
		err = userError(err)
	}
	return resourceFailure(err, "admin.user.mutation", authority.uid)
}

// applyAccountMutation 验证当前的权限，并审计该账号在其事务中的状态
func applyAccountMutation(
	ctx context.Context, tx *xorm.Session, authority accountMutationAuthority, event string, scope mutationScope,
	action func(*xorm.Session, *model.User, *model.User) error,
) error {
	guarded, err := lockMutationScope(tx, authority, scope)

	if err != nil {
		return err
	}

	current, u, err := lockMutationAccounts(tx, authority)

	if err != nil {
		return err
	}

	if err := validateMutationScope(scope, guarded, u); err != nil {
		return err
	}

	// 仅为创建操作创建一个新的账号
	if scope == createAccountMutation {
		u = &model.User{ID: security.UUID(), UID: security.UID(), CustomData: map[string]any{}}
	} else if u == nil {
		return apperrors.ErrUserNotFound
	}

	before := auditUserSnapshot(u)

	if err = action(tx, u, current); err != nil {
		return userError(err)
	}

	if authority.lockMachine != nil && u.Admin {
		return apperrors.WithContext(apperrors.ErrAccessForbidden, "admin.mutate_scoped")
	}

	record := authority.auditRecord(current, u.UID, event)

	if record.Details == nil {
		record.Details = map[string]any{}
	}

	record.Details["before"] = before
	record.Details["after"] = auditUserSnapshot(u)

	// 将修改前后的账号快照随同一次操作保存，便于对照具体变化
	return repository.WriteAudit(ctx, database.TransactionOf(tx), record)
}

// lockMachineMutationTarget 验证机器权限并排除管理员目标
func lockMachineMutationTarget(tx *xorm.Session, uid string) (*model.User, error) {
	var u *model.User

	var targets []model.User

	if err := tx.Where("uid=?", uid).ForUpdate().Find(&targets); err != nil {
		return nil, err
	}

	if len(targets) == 1 {
		u = &targets[0]

		if u.Admin {
			return nil, apperrors.ErrAdministratorInteractiveRequired
		}
	}

	return u, nil
}

// lockBrowserMutationAccounts 锁定操作者和目标，并重新检查活跃的管理员会话
func lockBrowserMutationAccounts(tx *xorm.Session, authority accountMutationAuthority) (*model.User, *model.User, error) {
	var current, u *model.User
	browser := authority.browser
	if err := browser.Validate(); err != nil {
		return nil, nil, err
	}

	// 同时取得操作者与目标账号，使用锁定后的记录再次检查管理员会话
	users, err := lockBrowserAccounts(tx, browser.User.ID, authority.uid)

	if err != nil {
		return nil, nil, err
	}

	for i := range users {
		if users[i].ID == browser.User.ID {
			current = &users[i]
		}

		if users[i].UID == authority.uid {
			u = &users[i]
		}
	}

	if err := browser.Recheck(tx, current); err != nil {
		return nil, nil, err
	}

	return current, u, nil
}

// noSelf 拒绝管理员对其自身安全状态的修改
func noSelf(u, actor *model.User) error {
	if actor != nil && u.ID == actor.ID {
		return apperrors.ErrAdministratorSelfChangeRejected
	}

	return nil
}

// CreateAccount 使用一次性初始密码创建已审计账号
func CreateAccount(ctx context.Context, engine *xorm.Engine, source OperationAuthority, req UserInput) (UserSummary, string, error) {
	authority := source.mutation(ctx)
	if authority.lockMachine != nil && req.Admin != nil {
		return UserSummary{}, "", apperrors.WithContext(apperrors.ErrAccessForbidden, "admin.user.create")
	}

	// 若请求创建管理员，还要校验授予该权限所需的额外条件
	if req.Admin != nil && *req.Admin {
		return UserSummary{}, "", apperrors.ErrAdministratorCreationRejected
	}

	password := security.Token()
	hash, err := security.HashPasswordContext(ctx, password)
	if err != nil {
		return UserSummary{}, "", err
	}

	var created *model.User
	err = mutateAccount(ctx, engine, authority, auditevent.AdminUserCreated, createAccountMutation, func(tx *xorm.Session, u, _ *model.User) error {
		if err := insertAccount(tx, u, req, hash); err != nil {
			return err
		}
		created = u
		return nil
	})
	if err != nil {
		return UserSummary{}, "", err
	}
	return summary(*created), password, nil
}

// insertAccount 创建新账号并重新加载其数据库管理的字段
func insertAccount(tx *xorm.Session, u *model.User, req UserInput, passwordHash string) error {
	if _, err := applyProfile(tx, u, req); err != nil {
		return err
	}

	u.PasswordHash = passwordHash
	u.MustChangePassword = true
	if req.Disabled != nil {
		u.Disabled = *req.Disabled
	}

	if err := repository.NewUserRepository(tx).Create(u); err != nil {
		return err
	}
	return reloadUser(tx, u)
}

// ChangeAccount 在所需的成员锁定范围内应用个人资料更新
func ChangeAccount(ctx context.Context, engine *xorm.Engine, source OperationAuthority, uid string, req UserInput) (UserSummary, error) {
	authority := source.account(ctx, uid)
	if authority.lockMachine != nil && req.Admin != nil {
		return UserSummary{}, apperrors.WithContext(apperrors.ErrAccessForbidden, "admin.user.update")
	}

	var updated *model.User

	// 在账号变更事务中取得当前目标，后面的修改都针对锁定的账号记录
	err := mutateAccount(ctx, engine, authority, auditevent.AdminUserUpdated, userUpdateScope(req),
		func(tx *xorm.Session, u, actor *model.User) error {
			if err := updateUser(ctx, tx, authority, u, actor, req); err != nil {
				return err
			}
			updated = u
			return nil
		})
	if err != nil {
		return UserSummary{}, err
	}
	return summary(*updated), nil
}

// userUpdateScope 确定哪些个人资料字段需要管理员权限保护
func userUpdateScope(req UserInput) mutationScope {
	if req.Admin != nil && *req.Admin {
		return administratorPromotion
	}
	if req.Admin != nil || req.Disabled != nil {
		return administratorMutation
	}
	return ordinaryMutation
}

// reloadUser 从持久化的值中更新响应字段和比较版本
func reloadUser(tx *xorm.Session, user *model.User) error {
	stored, err := repository.NewUserRepository(tx).ByID(user.ID)

	if err != nil {
		return err
	}

	*user = *stored
	return nil
}

// ReadAccountAudit 加载账号的事件选页
func ReadAccountAudit(ctx context.Context, engine *xorm.Engine, uid string, page model.Page) ([]auditView, int64, error) {
	items := []model.Audit{}
	tx := engine.Context(ctx)
	defer tx.Close()
	total, err := tx.Where("actor = ? OR target = ?", uid, uid).Desc("id").Limit(page.Size, page.Offset()).FindAndCount(&items)
	return publicAuditPage(items), total, resourceFailure(err, "admin.user.audit.read", uid)
}

// auditUserSnapshot 记录公共个人资料标志和身份验证能力的存在情况
func auditUserSnapshot(u *model.User) map[string]any {
	return map[string]any{
		"display_name": u.DisplayName, "username": u.Username, "admin": u.Admin, "disabled": u.Disabled,
		"email_set": u.Email != nil, "phone_set": u.Phone != nil, "has_password": u.PasswordHash != "",
		"totp_enabled": u.TOTPSecret != "", "temporary_password_expires_at": u.TemporaryPasswordExpiresAt,
		"totp_paused_until": u.TOTPPausedUntil,
	}
}
