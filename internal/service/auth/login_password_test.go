package auth

import (
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model"
)

// TestLoginPasswordAlwaysVerifiesBothPositions 验证登录结果中相同数量的检查项
func TestLoginPasswordAlwaysVerifiesBothPositions(t *testing.T) {
	active, expired := time.Now().Add(time.Minute), time.Now().Add(-time.Minute)
	originalOnly := &model.User{PasswordHash: "original"}
	withTemporary := &model.User{PasswordHash: "original", TemporaryPasswordHash: "temporary", TemporaryPasswordExpiresAt: &active}
	withExpired := &model.User{PasswordHash: "original", TemporaryPasswordHash: "temporary", TemporaryPasswordExpiresAt: &expired}

	for _, tt := range []struct {
		name, match string
		user        *model.User
		valid, temp bool
	}{
		{name: "missing account"},
		{name: "incorrect password", user: originalOnly},
		{name: "correct original", match: "original", user: withTemporary, valid: true},
		{name: "correct temporary", match: "temporary", user: withTemporary, valid: true, temp: true},
		{name: "expired temporary", match: "temporary", user: withExpired},
	} {
		t.Run(tt.name, func(t *testing.T) {
			checks := 0

			proof, valid, err := loginPassword(tt.user, "password", func(hash, _ string) (bool, error) {
				checks++
				return hash != "" && hash == tt.match, nil
			})
			if err != nil || checks != 2 || valid != tt.valid || proof.TemporaryPassword != tt.temp {
				t.Fatalf("checks %d, valid %t, temporary proof %t", checks, valid, proof.TemporaryPassword)
			}
		})
	}
}
