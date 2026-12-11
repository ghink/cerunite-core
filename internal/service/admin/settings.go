package admin

import (
	"context"
	stdjson "encoding/json"
	"errors"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"go.gh.ink/json"
	"xorm.io/xorm"
)

// settingsView 包含实例设置更新所需的修订内容
type settingsView struct {
	policy.Settings
	Revision int64 `json:"revision"`
}

// ReadSettings 加载实例策略及其当前版本
func ReadSettings(ctx context.Context, engine *xorm.Engine) (settingsView, error) {
	tx := engine.Context(ctx)
	defer tx.Close()
	return readSettings(tx)
}

// ParseSettingsPatch 将所需的修订与可编辑字段分开
func ParseSettingsPatch(fields map[string]stdjson.RawMessage) ([]byte, int64, error) {
	// 用指针区分缺失的修订号与合法的初始修订号 0
	var revision *int64
	if rawRevision, exists := fields["expected_revision"]; exists {
		if json.Unmarshal(rawRevision, &revision) != nil {
			return nil, 0, apperrors.WithField(apperrors.ErrFieldType, "expected_revision")
		}
	}
	if revision == nil {
		return nil, 0, apperrors.WithField(apperrors.ErrFieldRequired, "expected_revision")
	}
	if *revision < 0 {
		return nil, 0, apperrors.WithField(apperrors.ErrFieldNumberRange, "expected_revision")
	}

	// 修订号只用于并发校验，从即将写入的设置补丁中移除
	delete(fields, "expected_revision")
	patch, err := json.Marshal(fields)
	return patch, *revision, apperrors.WithContext(apperrors.WithCause(apperrors.ErrInternal, err), "settings.patch")
}

// readSettings 从同一快照中读取身份策略及其修订版
func readSettings(tx *xorm.Session) (settingsView, error) {
	settings, revision, err := policy.ReadRevision(tx)
	return settingsView{Settings: settings, Revision: revision}, apperrors.WithContext(err, "settings.read")
}

// UnlockLogin 为验证的登录标识符清除锁定状态
func UnlockLogin(ctx context.Context, engine *xorm.Engine, source OperationAuthority, rawIdentifier string) error {
	identifier, err := auth.NormaliseLoginIdentifier(rawIdentifier)
	if err != nil {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "admin.unlock_identifier")
	}
	return apperrors.WithContext(unlockIdentifier(ctx, engine, source.mutation(ctx), identifier), "admin.identifier.unlock")
}

// unlockIdentifier 在解除锁定并记录结果之前，重新验证当前权限
func unlockIdentifier(ctx context.Context, engine *xorm.Engine, authority accountMutationAuthority, identifier string) error {
	return database.Transact(ctx, engine, func(tx *xorm.Session) error {
		actor, err := authority.browser.Lock(tx)
		if err != nil {
			return err
		}

		target := ""
		user, err := repository.NewUserRepository(tx).ByLoginIdentifier(identifier)
		if err != nil && !errors.Is(err, apperrors.ErrRecordNotFound) {
			return err
		}
		if user != nil {
			target = user.UID
		}

		// 在清除独立缓存中的计数器之前，先检查审计插入操作
		if err := repository.WriteAudit(ctx, database.TransactionOf(tx), authority.auditRecord(actor, target, auditevent.AdminIdentifierUnlocked)); err != nil {
			return err
		}
		return policy.Unlock(ctx, identifier)
	})
}

// lockoutStatus 为单个登录标识符保留剩余的锁定状态
type lockoutStatus struct {
	Identifier       string `json:"identifier"`
	Locked           bool   `json:"locked"`
	RemainingSeconds int    `json:"remaining_seconds"`
}

// ReadAccountLockout 返回账号登录标识符的当前锁定状态
func ReadAccountLockout(ctx context.Context, engine *xorm.Engine, uid string) ([]lockoutStatus, error) {
	u, err := ReadAccount(ctx, engine, uid)
	if err != nil {
		return nil, err
	}
	items := []lockoutStatus{}
	for _, id := range []*string{u.Email, u.Phone, u.Username} {
		if id == nil {
			continue
		}
		ttl, err := policy.Locked(ctx, *id)
		if err != nil {
			return nil, resourceFailure(err, "admin.user.lockout.read", uid)
		}
		items = append(items, lockoutStatus{Identifier: *id, Locked: ttl > 0, RemainingSeconds: int(ttl / time.Second)})
	}
	return items, nil
}

// decodeSettings 应用提供的设置并替换语言映射
func decodeSettings(raw []byte, p *policy.Settings) error {
	// 先查看补丁提供了哪些字段，未提交的设置沿用当前值
	var fields map[string]stdjson.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return apperrors.WithField(apperrors.ErrFieldJSON, "request")
	}

	// 已提交的映射先清空再解码，使删除的语言或投递路由不会从旧设置中保留下来
	if _, ok := fields["code_mail_templates"]; ok {
		p.CodeMailTemplates = nil
	}

	// 排序只替换补丁中提供的渠道，拒绝无法表达顺序的空值
	if raw, ok := fields["message_priority"]; ok && string(raw) == "null" {
		return apperrors.WithField(apperrors.ErrFieldType, "message_priority")
	}
	if _, ok := fields["login_preference"]; ok {
		p.LoginPreference = ""
	}

	if _, ok := fields["message_routes"]; ok {
		p.MessageRoutes = model.MessageRoutes{}
	}
	if _, ok := fields["sms_templates"]; ok {
		p.SMSTemplates = nil
	}
	if _, ok := fields["brand_name_i18n"]; ok {
		p.BrandNameI18n = nil
	}
	if _, ok := fields["brand_tagline_i18n"]; ok {
		p.BrandTaglineI18n = nil
	}

	return decodeConfiguration(raw, p)
}

// SaveSettings 提交身份设置及其审计事件
func SaveSettings(ctx context.Context, engine *xorm.Engine, source OperationAuthority, patch []byte, expected int64) (settingsView, error) {
	var p settingsView
	err := database.Transact(ctx, engine, func(tx *xorm.Session) error {
		u, err := source.Browser.Lock(tx)
		if err != nil {
			return err
		}

		// 即使身份记录尚未创建，也要串行执行策略更新
		if err := lockIdentityPolicy(tx); err != nil {
			return err
		}
		var fields []string
		p, fields, err = prepareSettingsPatch(tx, patch, expected)
		if err != nil {
			return err
		}

		// 设置修订号和审计记录在同一事务中写入，审计失败时设置也会回滚
		if err := policy.SaveIdentity(tx, p.Settings); err != nil {
			return err
		}
		record := repository.AuditRecord(ctx, u.UID, "instance", auditevent.AdminSettingsUpdated, source.Address)
		setAuditChanges(record, fields)

		// 把审计事件写入当前事务，业务变更和审计记录一同提交
		return repository.WriteAudit(ctx, database.TransactionOf(tx), record)
	})
	if err != nil {
		return p, apperrors.WithContext(err, "admin.settings.save")
	}

	// 提交成功后清除默认语言缓存，并返回这次写入的新修订号
	policy.ForgetDefaultLocale()
	p.Revision++
	return p, nil
}

// prepareSettingsPatch 验证预期的版本和所需的服务配置
func prepareSettingsPatch(tx *xorm.Session, patch []byte, expected int64) (settingsView, []string, error) {
	p, err := readSettings(tx)
	if err != nil {
		return p, nil, err
	}
	if p.Revision != expected {
		return p, nil, apperrors.ErrSettingsChanged
	}

	// 保存变更前的可比较字段，稍后与写入结果对照
	before, err := snapshotConfiguration(p.Settings)
	if err != nil {
		return p, nil, err
	}

	// 在当前设置上应用补丁，再校验这些设置组合起来是否可用
	if err := decodeSettings(patch, &p.Settings); err != nil {
		return p, nil, err
	}
	if err := validateIdentitySettings(&p.Settings); err != nil {
		return p, nil, err
	}

	if p.BreachCheck {
		var sender connector.Record
		found, err := tx.SQL("SELECT * FROM connectors WHERE capability='breach' AND enabled FOR SHARE").Get(&sender)
		if err != nil {
			return p, nil, err
		}
		if !found {
			return p, nil, apperrors.WithField(apperrors.ErrBreachConnectorRequired, "breach_check")
		}
	}

	if err := validateDeliverySettings(tx, &p.Settings); err != nil {
		return p, nil, err
	}
	if err := validateMessageRoutes(tx, p.MessageRoutes, "message_routes"); err != nil {
		return p, nil, err
	}

	// 比较合并前后的实际配置，审计记录只收集发生变化的字段名
	after, err := snapshotConfiguration(p.Settings)
	return p, changedConfigurationFields(before, after), err
}
