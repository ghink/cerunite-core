package oidc

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/nativeflow"
	"xorm.io/builder"
)

// PollNativeLogin 返回经过验证的本地登录的状态或一次性结果
func PollNativeLogin(ctx context.Context, proof nativeflow.Proof) (nativeflow.Result, error) {
	n, r, e := readNativeProof(ctx, proof, "")
	if e != nil {
		return nativeflow.Result{}, e
	}

	// 轮询待处理的请求时不披露平台身份或账号
	if n.Status == "pending" || n.Status == "denied" {
		return nativeflow.Result{Status: n.Status}, nil
	}
	if n.Status != "ready" || !r.Complete {
		return nativeflow.Result{}, nativeFailure()
	}

	code, e := consumeNativeResult(ctx, n, r)
	if e != nil {
		return nativeflow.Result{}, e
	}
	return nativeflow.Result{
		Status: "complete", Code: code, State: r.Auth.State, RedirectURI: r.Auth.RedirectURI,
		ExpiresIn: int(authorisationCodeLifetime / time.Second),
	}, nil
}

// consumeNativeResult 重新验证授权权限，并原子性地交换一个准备好的代码请求
func consumeNativeResult(ctx context.Context, n *nativeRequest, r *Request) (string, error) {
	var code string

	// 回调中的数据库步骤共用同一事务，返回错误时整笔操作回滚
	err := database.TransactSQL(ctx, database.ForContext(ctx).DB().DB, nil, func(tx database.Transaction) error {
		data, e := tokenData(r)
		if e != nil {
			return nativeFailure()
		}

		// 在消耗准备好的交互之前，先锁定授权权限
		if _, e = lockGrant(ctx, tx, data, true); e != nil {
			if apperrors.ServerFailure(e) {
				return apperrors.WithContext(e, "oidc.native.result.grant")
			}
			return nativeFailure()
		}
		result, e := database.ExecBuilder(ctx, tx, builder.Postgres().Update(builder.Eq{"status": "consumed"}).From("native_requests").
			Where(builder.And(builder.Eq{"request_id": n.RequestID, "status": "ready"}, builder.Expr("expires_at>clock_timestamp()"))))
		if e != nil {
			return e
		}

		// 仅由成功把就绪请求改为已使用的调用方生成并保存授权码
		count, e := result.RowsAffected()
		if e != nil {
			return e
		}
		if count != 1 {
			return nativeFailure()
		}

		code = security.Token()
		return storeAuthCode(ctx, tx, r.ID, code)
	})
	if err != nil {
		return "", err
	}
	return code, nil
}
