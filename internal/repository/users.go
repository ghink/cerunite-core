// Package repository 读取并修改持久账号和授权记录
package repository

import (
	"context"
	"slices"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"

	"xorm.io/builder"
	"xorm.io/xorm"
)

// UserRepository 在一个数据库会话中加载和写入用户账号
type UserRepository struct{ session *xorm.Session }

// NewUserRepository 为提供的数据库会话创建用户存储库
func NewUserRepository(session *xorm.Session) *UserRepository {
	return &UserRepository{session: session}
}

// ByUID 通过公共标识符加载账号
func (r *UserRepository) ByUID(uid string) (*model.User, error) {
	u := new(model.User)
	ok, err := r.session.Where("uid = ?", uid).Get(u)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, apperrors.ErrRecordNotFound
	}
	return u, nil
}

// ByID 根据数据库标识符加载账号
func (r *UserRepository) ByID(id string) (*model.User, error) {
	u := new(model.User)
	ok, err := r.session.Where("id = ?", id).Get(u)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, apperrors.ErrRecordNotFound
	}
	return u, nil
}

// ByIdentifier 通过公共 UID、标准化电子邮件地址或电话号码加载账号
func (r *UserRepository) ByIdentifier(identifier string) (*model.User, error) {
	identifier = strings.TrimSpace(identifier)
	if security.ValidUID(identifier) {
		return r.ByUID(identifier)
	}
	u := new(model.User)
	var ok bool
	var err error
	if strings.Contains(identifier, "@") {
		ok, err = r.session.Where("email = ?", strings.ToLower(identifier)).Get(u)
	} else {
		ok, err = r.session.Where("phone = ?", identifier).Get(u)
	}
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, apperrors.ErrRecordNotFound
	}
	return u, nil
}

// Create 在同一事务中创建账号和注册记录，已有事务时由调用者负责提交
func (r *UserRepository) Create(user *model.User) error {
	if r.session.IsInTx() {
		return r.createUser(user)
	}
	if err := r.session.Begin(); err != nil {
		return err
	}
	defer r.session.Rollback()
	if err := r.createUser(user); err != nil {
		return err
	}
	return r.session.Commit()
}

// createUser 分配账号标识符并按报表时区登记注册日期
func (r *UserRepository) createUser(user *model.User) error {
	if user.ID == "" {
		user.ID = security.UUID()
	}
	if user.UID == "" {
		user.UID = security.UID()
	}
	if !security.ValidUID(user.UID) {
		return apperrors.ErrUIDInvalid
	}
	if user.CreatedAt.IsZero() {
		user.CreatedAt = time.Now().UTC()
	}
	user.CreatedAt = user.CreatedAt.Truncate(time.Microsecond)
	if _, err := r.session.NoAutoTime().Insert(user); err != nil {
		return err
	}
	day := user.CreatedAt.In(model.ReportingZone).Format(time.DateOnly)
	_, err := r.session.Table("account_registrations").Insert(map[string]any{"registered_on": day})
	return err
}

// ByUID 通过公共标识符加载账号
func ByUID(ctx context.Context, uid string) (*model.User, error) {
	s := database.ForContext(ctx).NewSession().Context(ctx)
	defer s.Close()
	return NewUserRepository(s).ByUID(uid)
}

// ByID 根据数据库标识符加载账号
func ByID(ctx context.Context, id string) (*model.User, error) {
	s := database.ForContext(ctx).NewSession().Context(ctx)
	defer s.Close()
	return NewUserRepository(s).ByID(id)
}

// ByIdentifier 通过公共 UID、标准化电子邮件地址或电话号码加载账号
func ByIdentifier(ctx context.Context, identifier string) (*model.User, error) {
	s := database.ForContext(ctx).NewSession().Context(ctx)
	defer s.Close()
	return NewUserRepository(s).ByIdentifier(identifier)
}

// CountOtherAdministrators 在调用者拥有会员资格锁的情况下，统计启用的管理员数量
func CountOtherAdministrators(tx *xorm.Session, id string) (int64, error) {
	return tx.Where("admin = true AND disabled = false AND id <> ?", id).Count(new(model.User))
}

// RevokeUser 撤销调用者事务中的账号会话、依赖方授权和个人令牌
func RevokeUser(ctx context.Context, session *xorm.Session, user *model.User) error {
	if user == nil {
		return apperrors.ErrRecordNotFound
	}

	// 在删除会话和撤销授权之前，先锁定该账号
	var locked []model.User
	if err := session.Table("users").Cols("id").Where("id = ?", user.ID).ForUpdate().Find(&locked); err != nil {
		return err
	}
	if len(locked) != 1 {
		return apperrors.ErrRecordNotFound
	}

	// 终止会话并撤销所有剩余的凭据类型
	if err := EndRPSessions(ctx, database.TransactionOf(session), RPSessionScope{Subject: user.UID}); err != nil {
		return err
	}
	if _, err := session.Where("user_id = ?", user.ID).Delete(new(model.Session)); err != nil {
		return err
	}
	if _, err := RevokeTokenGrants(ctx, database.TransactionOf(session), TokenGrantScope{Subject: &user.UID, IncludeRevoked: true}); err != nil {
		return err
	}
	if _, err := session.Table("personal_tokens").Where("user_id=? AND revoked_at IS NULL", user.ID).
		SetExpr("revoked_at", "clock_timestamp()").Update(map[string]any{}); err != nil {
		return err
	}
	return nil
}

// RevokeSession 撤销一个会话及其相关的应用授权
func RevokeSession(ctx context.Context, session *xorm.Session, user *model.User, id string) (bool, error) {
	if user == nil {
		return false, apperrors.ErrRecordNotFound
	}
	var locked []model.User
	if err := session.Table("users").Cols("id").Where("id = ?", user.ID).ForUpdate().Find(&locked); err != nil {
		return false, err
	}
	if len(locked) != 1 {
		return false, apperrors.ErrRecordNotFound
	}
	affected, err := session.Where("id = ? AND user_id = ?", id, user.ID).Delete(new(model.Session))
	if err != nil || affected == 0 {
		return false, err
	}

	// 浏览器会话删除成功后，在同一事务中结束关联的依赖方会话并撤销该会话的令牌授权
	if err := EndRPSessions(ctx, database.TransactionOf(session), RPSessionScope{Subject: user.UID, SessionID: id}); err != nil {
		return false, err
	}
	_, err = RevokeTokenGrants(ctx, database.TransactionOf(session), TokenGrantScope{Subject: &user.UID, SessionID: &id})
	return err == nil, err
}

// Audit 使用公共账号标识符持续记录尽力而为的审计事件
func Audit(ctx context.Context, actor, target, event, ip string) {
	PersistAudit(ctx, AuditRecord(ctx, actor, target, event, ip))
}

// ByLoginIdentifier 通过用户名或认证联系人加载账号
func ByLoginIdentifier(ctx context.Context, identifier string) (*model.User, error) {
	session := database.ForContext(ctx).NewSession().Context(ctx)
	defer session.Close()
	return NewUserRepository(session).ByLoginIdentifier(identifier)
}

// ByLoginIdentifier 在仓库的会话中解析已验证的联系人或用户名
func (r *UserRepository) ByLoginIdentifier(identifier string) (*model.User, error) {
	if strings.Contains(identifier, "@") || strings.HasPrefix(identifier, "+") {
		return r.ByIdentifier(identifier)
	}
	u := new(model.User)
	ok, err := r.session.Where(`lower(username COLLATE "C") = ?`, strings.ToLower(identifier)).Get(u)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, apperrors.ErrRecordNotFound
	}
	return u, nil
}

// RetireReplacedAvatar 在已锁定的账号改写头像前，标记旧图片以便后台清理
func RetireReplacedAvatar(tx *xorm.Session, userID, nextURL string) error {
	current := builder.Select("avatar_url").From("users").Where(builder.Eq{"id": userID})
	_, err := tx.Table("media_assets").Where("user_id=? AND url<>?", userID, nextURL).
		In("url", current).SetExpr("retired_at", "now()").Update(map[string]any{"state": "retired"})
	return err
}

// DeleteUser 在外键清除资源归属前，先退役账号的全部头像
func DeleteUser(tx *xorm.Session, user *model.User) error {
	if _, err := tx.Table("media_assets").Where("user_id=?", user.ID).SetExpr("retired_at", "now()").
		Update(map[string]any{"state": "retired"}); err != nil {
		return err
	}
	_, err := tx.ID(user.ID).Delete(new(model.User))
	return err
}

// UpdateUserProfile 保存锁定账号的指定字段，并在同一事务中退役旧头像、通知原联系方式
func UpdateUserProfile(ctx context.Context, tx *xorm.Session, before, after *model.User, columns ...string) error {
	if slices.Contains(columns, "avatar_url") && before.AvatarURL != after.AvatarURL {
		if err := RetireReplacedAvatar(tx, before.ID, after.AvatarURL); err != nil {
			return err
		}
	}
	if slices.Contains(columns, "temporary_password_expires_at") {
		tx.Nullable("temporary_password_expires_at", "totp_paused_until")
	}
	if _, err := tx.ID(before.ID).Cols(columns...).Update(after); err != nil {
		return err
	}
	if slices.Contains(columns, "email") || slices.Contains(columns, "phone") {
		return queuePreviousContacts(ctx, database.TransactionOf(tx), before, after)
	}
	return nil
}
