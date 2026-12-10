package oidc

import (
	"context"
	"database/sql"
	"errors"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/nativeflow"
)

// readNativeProof 检查交互状态并验证处理程序、客户端和原始 PKCE 凭证
func readNativeProof(ctx context.Context, input nativeflow.Proof, requiredStatus string) (*nativeRequest, *Request, error) {
	if len(input.Handle) != 43 {
		return nil, nil, nativeFailure()
	}

	n := new(nativeRequest)
	found, e := database.ForContext(ctx).Context(ctx).
		Where("handle_hash=? AND expires_at>clock_timestamp()", security.Digest(input.Handle)).Get(n)
	if e != nil {
		return nil, nil, e
	}
	if !found || requiredStatus != "" && n.Status != requiredStatus {
		return nil, nil, nativeFailure()
	}

	r, e := S.Request(ctx, n.RequestID)
	if errors.Is(e, sql.ErrNoRows) {
		return nil, nil, nativeFailure()
	}
	if e != nil {
		return nil, nil, apperrors.WithContext(e, "oidc.native.proof.request")
	}

	// 请求句柄、客户端和 PKCE 校验值必须属于同一笔小程序登录
	if r.Auth.ClientID != input.ClientID || !matchesS256Proof(input.Verifier, r.Auth.CodeChallenge) {
		return nil, nil, nativeFailure()
	}
	if e := nativePrincipalLimit(ctx, r.Auth.ClientID, n.SubjectHash); e != nil {
		return nil, nil, e
	}
	return n, r, nil
}
