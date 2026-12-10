package account

import (
	"context"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	authsvc "git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// RegenerateRecovery 在二次因素验证后替换恢复代码
func RegenerateRecovery(ctx context.Context, engine *xorm.Engine, a Authority, code string) ([]string, error) {
	// 敏感操作要求近期认证，先核对当前会话的验证时间
	if err := a.RequireRecent(); err != nil {
		return nil, err
	}

	// 在第二个验证因素被接受之后才生成替换值
	ctx = database.WithEngine(ctx, engine)
	var recovery []string
	factor, err := authsvc.VerifySecondFactorWithAction(ctx, a.User, code, nil, func(tx *xorm.Session, _ model.AuthenticationFactor) error {
		if err := authsvc.LockRecentAccount(tx, a.Session, a.User); err != nil {
			return authsvc.SessionFailure(err, apperrors.ErrVerificationExpired, "account.recovery.replace")
		}
		values, records, err := newRecoveryCodes(a.User.ID)
		if err != nil {
			return err
		}
		recovery = values
		return replaceRecoveryCodes(ctx, tx, a, records)
	})

	if err != nil {
		return nil, err
	}
	if factor == "" {
		return nil, failed()
	}
	return recovery, nil
}

// newRecoveryCodes 创建恢复值及其匹配的存储哈希值
func newRecoveryCodes(userID string) ([]string, []model.RecoveryCode, error) {
	const count = 10
	values := make([]string, count)
	records := make([]model.RecoveryCode, count)
	now := time.Now().UTC()
	for i := range values {
		values[i] = security.RecoveryCode()
		hash, err := security.MAC(data.StrConcat("recovery:", userID, ":", strings.ToLower(values[i])))
		if err != nil {
			return nil, nil, err
		}
		records[i] = model.RecoveryCode{UserID: userID, Hash: hash, CreatedAt: now}
	}
	return values, records, nil
}

// replaceRecoveryCodes 替换恢复哈希值，并在验证事务中记录它们的审计记录
func replaceRecoveryCodes(ctx context.Context, tx *xorm.Session, a Authority, records []model.RecoveryCode) error {
	if _, err := tx.Where("user_id = ?", a.User.ID).Delete(new(model.RecoveryCode)); err != nil {
		return err
	}
	if _, err := tx.Insert(&records); err != nil {
		return err
	}

	// 旧恢复码删除、新恢复码入库和审计一同提交，中途失败时旧码仍然可用
	return repository.WriteAudit(ctx, database.TransactionOf(tx),
		repository.AuditRecord(ctx, a.User.UID, a.User.UID, auditevent.AccountRecoveryRegenerated, a.Address),
	)
}
