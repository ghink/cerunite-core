package account

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	authsvc "git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"github.com/pquerna/otp/totp"
	"xorm.io/xorm"
)

// enrolment 存储待处理的 TOTP 注册状态
type enrolment struct {
	Secret    string `json:"secret"`
	SessionID string `json:"session_id"`
}

// BeginTOTP 准备一个与会话绑定的 TOTP 密钥及其授权 URI
func BeginTOTP(ctx context.Context, a Authority) (string, string, error) {
	if err := a.RequireRecent(); err != nil {
		return "", "", err
	}
	if a.User.TOTPSecret != "" {
		return "", "", apperrors.ErrTOTPAlreadyEnabled
	}
	p, err := policy.Get(ctx)
	if err != nil {
		return "", "", err
	}
	key, err := totp.Generate(totp.GenerateOpts{Issuer: p.BrandName, AccountName: a.User.UID, SecretSize: 20})
	if err != nil {
		return "", "", err
	}

	// 在写入存储前封装敏感值，后续使用时再打开
	sealed, err := security.Seal(key.Secret())
	if err != nil {
		return "", "", err
	}
	if err := cache.Put(ctx, "totp-enrol", a.User.ID, enrolment{sealed, a.Session.ID}, 5*time.Minute); err != nil {
		return "", "", err
	}
	return key.Secret(), key.URL(), nil
}

// TOTPConfirmation 在注册后携带新的账号会话和恢复代码
type TOTPConfirmation struct {
	// User 包含已更新的账号信息
	User *model.User
	// Session 包含新颁发的浏览器会话
	Session *model.Session
	// Token 验证替换会话 Cookie
	Token string
	// Recovery 保存替换恢复代码的单次显示值
	Recovery []string
}

// ConfirmTOTP 验证注册并原子性替换账号会话
func ConfirmTOTP(ctx context.Context, req authsvc.BrowserAuthentication, a Authority, code string) (TOTPConfirmation, error) {
	if err := a.RequireRecent(); err != nil {
		return TOTPConfirmation{}, err
	}
	if allowed, err := cache.Allow(ctx, "totp-enrol-attempt", a.User.UID, 10, 5*time.Minute); err != nil {
		return TOTPConfirmation{}, err
	} else if !allowed {
		return TOTPConfirmation{}, apperrors.ErrRequestRateLimited
	}

	// 验证码必须匹配当前账号和会话发起的绑定，验证通过后再生成恢复码
	pending, step, err := verifyTOTPEnrolment(ctx, a.User.ID, a.Session.ID, code)
	if err != nil {
		return TOTPConfirmation{}, err
	}
	recovery, records, err := newRecoveryCodes(a.User.ID)
	if err != nil {
		return TOTPConfirmation{}, err
	}
	evidence := authsvc.AdditionalFactorEvidence(a.Session, model.FactorTOTP)
	updated, session, token, err := authsvc.ReplaceBrowserSession(ctx, req, a.User, evidence, func(tx *xorm.Session) error {
		return persistTOTPEnrolment(ctx, tx, a, pending, step, records)
	})
	if err != nil {
		return TOTPConfirmation{}, authsvc.SessionFailure(err, apperrors.ErrVerificationExpired, "account.totp_confirm")
	}
	return TOTPConfirmation{User: updated, Session: session, Token: token, Recovery: recovery}, nil
}

// verifyTOTPEnrolment 验证与会话绑定的代码，并保留未改变的注册证据
func verifyTOTPEnrolment(ctx context.Context, userID, sessionID, code string) (enrolment, int64, error) {
	var pending enrolment
	snapshot, err := cache.GetSnapshot(ctx, "totp-enrol", userID, &pending)
	if err != nil {
		return enrolment{}, 0, authsvc.SessionFailure(err, apperrors.ErrTOTPEnrolmentExpired, "account.verify_totp_enrolment")
	}
	if pending.SessionID != sessionID {
		return enrolment{}, 0, apperrors.ErrTOTPEnrolmentExpired
	}
	secret, err := security.Open(pending.Secret)
	if err != nil {
		return enrolment{}, 0, apperrors.WithContext(apperrors.WithCause(apperrors.ErrInternal, err), "totp.enrolment")
	}
	step, valid := authsvc.TOTPStep(secret, code, time.Now().UTC())
	if !valid {
		return enrolment{}, 0, apperrors.ErrTOTPCodeInvalid
	}

	// 只有缓存里仍是本次使用的挑战时才删除，保留之后签发的新挑战
	removed, err := cache.RemoveIfEqual(ctx, "totp-enrol", userID, snapshot)
	if err != nil {
		return enrolment{}, 0, authsvc.SessionFailure(err, apperrors.ErrTOTPEnrolmentExpired, "account.verify_totp_enrolment")
	}
	if !removed {
		return enrolment{}, 0, apperrors.ErrTOTPEnrolmentExpired
	}
	return pending, step, nil
}

// DisableTOTP 在放弃当前注册之前，验证第二因素的存在
func DisableTOTP(ctx context.Context, engine *xorm.Engine, a Authority, code string) error {
	// 敏感操作要求近期认证，先核对当前会话的验证时间
	if err := a.RequireRecent(); err != nil {
		return err
	}
	if a.User.Admin {
		reader := engine.NewSession().Context(ctx)
		err := requireAdministratorPasskey(reader, a.User.ID)
		reader.Close()
		if err != nil {
			return err
		}
	}

	// 仅在移除验证因素并进行审计后使用该因素
	ctx = database.WithEngine(ctx, engine)
	factor, err := authsvc.VerifySecondFactorWithAction(ctx, a.User, code, nil, func(tx *xorm.Session, _ model.AuthenticationFactor) error {
		return disableTOTP(ctx, tx, a)
	})
	if err != nil {
		return err
	}
	if factor == "" {
		return failed()
	}
	return nil
}

// disableTOTP 在凭证事务中移除已注册的凭据和会话
func disableTOTP(ctx context.Context, tx *xorm.Session, a Authority) error {
	if err := authsvc.LockRecentAccount(tx, a.Session, a.User); err != nil {
		return authsvc.SessionFailure(err, apperrors.ErrVerificationExpired, "account.totp.disable")
	}
	if a.User.Admin {
		if err := requireAdministratorPasskey(tx, a.User.ID); err != nil {
			return err
		}
	}

	// 仅移除验证因素已通过的注册信息
	changes := map[string]any{"totp_secret": "", "totp_last_step": 0, "updated_at": time.Now().UTC()}
	repository.ClearTemporaryAccess(changes)
	count, err := tx.Table(new(model.User)).Where("id = ? AND totp_secret = ?", a.User.ID, a.User.TOTPSecret).Update(changes)
	if err != nil {
		return err
	}
	if count != 1 {
		return failed()
	}
	if _, err := tx.Where("user_id = ?", a.User.ID).Delete(new(model.RecoveryCode)); err != nil {
		return err
	}
	if err := repository.RevokeUser(ctx, tx, a.User); err != nil {
		return err
	}
	return repository.WriteAudit(ctx, database.TransactionOf(tx), repository.AuditRecord(ctx, a.User.UID, a.User.UID, auditevent.AccountTOTPDisable, a.Address))
}

// requireAdministratorPasskey 验证在禁用 TOTP 时是否仍存在第二个验证因素
func requireAdministratorPasskey(tx *xorm.Session, userID string) error {
	exists, err := tx.Where("user_id = ?", userID).Exist(new(model.Credential))
	if err != nil {
		return err
	}
	if !exists {
		return apperrors.ErrAdministratorPasskeyRequired
	}
	return nil
}

// persistTOTPEnrolment 存储已注册的验证因素和撤销及审计所需的恢复代码
func persistTOTPEnrolment(ctx context.Context, tx *xorm.Session, a Authority, pending enrolment, step int64, records []model.RecoveryCode) error {
	if err := authsvc.LockRecentAccount(tx, a.Session, a.User); err != nil {
		return authsvc.SessionFailure(err, apperrors.ErrVerificationExpired, "account.persist_totp_enrolment")
	}

	changes := map[string]any{"totp_secret": pending.Secret, "totp_last_step": step, "updated_at": time.Now().UTC()}
	repository.ClearTemporaryAccess(changes)
	n, err := tx.Table(new(model.User)).Where("id = ? AND (totp_secret = '' OR totp_secret IS NULL)", a.User.ID).Update(changes)

	if err != nil {
		return err
	}

	if n != 1 {
		return failed()
	}

	if _, err = tx.Insert(&records); err != nil {
		return err
	}

	// 在这次账号变更的事务中一并撤销现有会话、应用授权和个人令牌
	if err = repository.RevokeUser(ctx, tx, a.User); err != nil {
		return err
	}

	err = repository.WriteAudit(ctx, database.TransactionOf(tx), repository.AuditRecord(ctx, a.User.UID, a.User.UID, auditevent.AccountTOTPEnable, a.Address))
	return err
}
