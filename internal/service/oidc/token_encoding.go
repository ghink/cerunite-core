package oidc

import (
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	"go.gh.ink/json"
)

// encodeAccessToken 将选定的作用域序列化，但不改变原始的刷新权限
func encodeAccessToken(data *TokenData) ([]byte, error) {
	access := *data
	access.Scopes = data.GetScopes()
	return encodeTokenData(&access)
}

// encodeTokenData 对未暴露其内容的令牌证据编码失败进行分类
func encodeTokenData(data *TokenData) ([]byte, error) {
	raw, err := json.Marshal(data)
	if err != nil {
		return nil, apperrors.WithContext(apperrors.WithCause(apperrors.ErrInternal, err), "oidc.token.encode")
	}
	return raw, nil
}
