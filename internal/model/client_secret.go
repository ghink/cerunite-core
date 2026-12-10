package model

import (
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
)

// MatchClientSecret 验证当前哈希值和之前哈希值，并返回任何适用的重叠截止日期
func MatchClientSecret(current, previous, presented string, expires *time.Time, at time.Time) (time.Time, bool) {
	if presented == "" {
		return time.Time{}, false
	}
	if security.Equal(current, presented) {
		return time.Time{}, true
	}
	if expires != nil && expires.After(at) && security.Equal(previous, presented) {
		return *expires, true
	}
	return time.Time{}, false
}

// MatchSecret 验证客户端身份验证凭据是否与当前轮换配对一致
func (c Client) MatchSecret(presented string, at time.Time) (time.Time, bool) {
	if c.Kind != "confidential" || c.Disabled {
		return time.Time{}, false
	}
	return MatchClientSecret(c.SecretHash, c.PreviousSecretHash, presented, c.PreviousSecretExpiresAt, at)
}
