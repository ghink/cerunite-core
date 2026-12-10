package auth

import (
	"context"
	"errors"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/logger"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"xorm.io/xorm"
)

// CheckContactPolicy 根据账号持有的身份设置，验证是否允许该身份登录
func (c *CodeChallenge) CheckContactPolicy(ctx context.Context, tx *xorm.Session) error {
	return policy.CheckContactAdmission(tx.Context(ctx), c.Identifier, c.Purpose == "register")
}

// ClaimContactCode 在账号写入事务中登记验证码兑换回执，并复核本次挑战
func ClaimContactCode(ctx context.Context, tx *xorm.Session, id string, challenge *CodeChallenge) error {
	const statement = `INSERT INTO contact_code_redemptions(hash,expires_at)
 VALUES(?,clock_timestamp()+? * interval '1 second') ON CONFLICT(hash) DO NOTHING`
	result, err := tx.Exec(statement, security.Digest(id), int64(contactCodeLifetime/time.Second))
	if err != nil {
		return err
	}

	// 只有成功登记兑换回执的请求才能继续，并发提交同一验证码时只接受一次
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count == 0 {
		return denied()
	}
	return acceptCodeAttempt(ctx, id, challenge, true, false)
}

// ConsumeCode 仅在其确切的快照和预算预测保持最新时，才使用之前验证过的证据
func ConsumeCode(ctx context.Context, id string, verified *CodeChallenge) error {
	if id == "" || len(id) > 128 || verified == nil {
		return apperrors.WithContext(apperrors.ErrAuthenticationDenied, "authentication.code.consume")
	}

	return apperrors.WithContext(acceptCodeAttempt(ctx, id, verified, true, true), "authentication.code.consume")
}

// ClearCommittedCode 在数据库权限使用完毕后，清除缓存的证据
func ClearCommittedCode(ctx context.Context, id string, challenge *CodeChallenge, operation string) {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if err := ConsumeCode(cleanup, id, challenge); err != nil && !errors.Is(err, apperrors.ErrAuthenticationDenied) {
		logger.RetainFailure(ctx, apperrors.WithContext(err, operation))
	}
}
