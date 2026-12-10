package oidc

import (
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model"

	"go.gh.ink/json"
)

// matchesGrantProof 验证派生会话的不可变验证因素和验证时间
func matchesGrantProof(raw string, authenticatedAt time.Time, grant *TokenData) bool {
	var proof model.AuthenticationProof
	return json.Unmarshal([]byte(raw), &proof) == nil && proof.Valid() && proof == grant.Proof && authenticatedAt.Equal(grant.AuthTime)
}
