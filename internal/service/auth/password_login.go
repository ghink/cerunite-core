package auth

import (
	"context"
	"errors"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
)

// AuthenticatePassword 验证密码，并返回账号和凭证以供浏览器身份验证使用
func AuthenticatePassword(ctx context.Context, address, identifier, password string) (*model.User, model.AuthenticationProof, error) {
	// 按请求来源单独计数，超过本时间窗口的额度就提前返回
	allowed, err := cache.Allow(ctx, "password-ip", address, 30, 5*time.Minute)
	if err != nil {
		return nil, model.AuthenticationProof{}, err
	}
	if !allowed {
		return nil, model.AuthenticationProof{}, apperrors.ErrAuthenticationRateLimited
	}
	identifier, err = NormaliseLoginIdentifier(identifier)
	if err != nil {
		return nil, model.AuthenticationProof{}, denied()
	}

	// 在安排密码派生之前，请检查已验证的源限制
	allowed, err = cache.Allow(ctx, "password-id", security.Digest(identifier), 10, 5*time.Minute)
	if err != nil {
		return nil, model.AuthenticationProof{}, err
	}
	if !allowed {
		return nil, model.AuthenticationProof{}, apperrors.ErrAuthenticationRateLimited
	}
	ttl, err := policy.Locked(ctx, identifier)
	if err != nil {
		return nil, model.AuthenticationProof{}, err
	}
	if ttl > 0 {
		return nil, model.AuthenticationProof{}, apperrors.WithRetryAfter(apperrors.ErrAuthenticationLocked, ttl)
	}
	return checkPasswordCredential(ctx, identifier, password)
}

// checkPasswordCredential 验证密码的两个位置，并更新标识符的失败次数
func checkPasswordCredential(ctx context.Context, identifier, password string) (*model.User, model.AuthenticationProof, error) {
	user, err := repository.ByLoginIdentifier(ctx, identifier)
	if err != nil && !errors.Is(err, apperrors.ErrRecordNotFound) {
		return nil, model.AuthenticationProof{}, SessionFailure(err, apperrors.ErrAuthenticationVerification, "auth.login.lookup")
	}

	proof, valid, err := loginPassword(user, password, func(hash, password string) (bool, error) {
		return security.VerifyPasswordContext(ctx, hash, password)
	})
	if err != nil {
		return user, model.AuthenticationProof{}, err
	}

	// 记录失败的尝试或清除已验证凭据的计数器
	if !valid || user == nil || user.Disabled {
		if err := policy.Failure(ctx, identifier); err != nil {
			return user, model.AuthenticationProof{}, SessionFailure(err, apperrors.ErrAuthenticationVerification, "auth.login.failures.record")
		}
		return user, model.AuthenticationProof{}, denied()
	}
	if err := policy.ClearFailures(ctx, identifier); err != nil {
		return user, model.AuthenticationProof{}, SessionFailure(err, apperrors.ErrAuthenticationVerification, "auth.login.failures.clear")
	}
	return user, proof, nil
}

// loginPassword 在选择原始凭证或临时凭证之前，需要同时验证凭证的位置
func loginPassword(u *model.User, password string, verify func(string, string) (bool, error)) (model.AuthenticationProof, bool, error) {
	var original, temporary string
	if u != nil {
		original = u.PasswordHash
		if TemporaryPasswordActive(u, time.Now()) {
			temporary = u.TemporaryPasswordHash
		}
	}

	// 空哈希仍然使用虚拟参数进行密码派生
	originalMatch, err := verify(original, password)
	if err != nil {
		return model.AuthenticationProof{}, false, err
	}
	temporaryMatch, err := verify(temporary, password)
	if err != nil {
		return model.AuthenticationProof{}, false, err
	}
	proof := model.NewAuthenticationProof(model.FactorPassword)
	if originalMatch && original != "" {
		return proof, true, nil
	}
	proof.TemporaryPassword = temporaryMatch && temporary != "" && TemporaryPasswordActive(u, time.Now())
	return proof, proof.TemporaryPassword, nil
}
