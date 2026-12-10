package management

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// tokenCapacity 删除过期的访问记录，并检查凭据的实时令牌限制
func tokenCapacity(tx *xorm.Session, id string) (bool, error) {
	if _, err := tx.Table("management_tokens").
		Where("credential_id=? AND expires_at<=clock_timestamp()", id).Delete(); err != nil {
		return false, err
	}
	count, err := tx.Table("management_tokens").Where("credential_id=?", id).Count()
	return count < 100 && err == nil, err
}

// persistToken 在调用者事务中存储一个持有凭据及其审计记录
func persistToken(ctx context.Context, tx *xorm.Session, item *credential, now time.Time, seconds int, address string) (string, error) {
	raw := data.StrConcat(security.ManagementTokenPrefix, security.Token())
	_, err := tx.Table("management_tokens").
		Insert(map[string]any{
			"hash":          security.Digest(raw),
			"credential_id": item.ID,
			"revision":      item.Revision,
			"created_at":    now.Format(time.RFC3339Nano),
			"expires_at":    now.Add(time.Duration(seconds) * time.Second).Format(time.RFC3339Nano),
		})
	if err != nil {
		return "", err
	}
	if _, err := tx.Table("management_credentials").Where("id=?", item.ID).
		SetExpr("last_used_at", "clock_timestamp()").Update(map[string]any{}); err != nil {
		return "", err
	}

	record := repository.AuditRecord(ctx, data.StrConcat("machine:", item.ID), item.ID, auditevent.ManagementTokenIssued, address)
	record.Details = map[string]any{"credential_id": item.ID, "credential_type": "management"}

	// 将签发事件归到机器凭据名下，审计通过标识关联凭据
	if err := repository.WriteAudit(ctx, database.TransactionOf(tx), record); err != nil {
		return "", err
	}
	return raw, nil
}
