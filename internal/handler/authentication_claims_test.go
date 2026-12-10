package handler

import (
	"slices"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// TestDeviceAuthenticationClaims 验证来自独立存储的验证因素中的签名协议引用
func TestDeviceAuthenticationClaims(t *testing.T) {
	base := newBoundaryFixture(t)
	enableDeviceTest(t, true)
	defer resetDeviceRate(t)

	// 对比真实的签名声明，以寻找独立的验证因素组合
	for _, test := range []struct {
		name  string
		proof model.AuthenticationProof
		amr   []string
	}{
		{"SMS", model.AuthenticationProof{Version: 1, Primary: model.FactorSMSCode}, []string{"otp", "sms"}},
		{"TOTP", model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, Second: model.FactorTOTP}, []string{"pwd", "otp", "mfa"}},
		{"recovery", model.AuthenticationProof{Version: 1, Primary: model.FactorEmailCode, Second: model.FactorRecoveryCode}, []string{"otp", "mfa"}},
		{"passkey", model.AuthenticationProof{Version: 1, Primary: model.FactorPasskey, UserVerified: true}, []string{"pop", "user", "mfa"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			resetDeviceRate(t)
			fixture := newDeviceFixture(t, base.app, &base.key.PublicKey, test.name)
			fixture.source.Proof = test.proof
			fixture.source.Method, fixture.source.MFA = "unverified-display", false

			if _, err := database.E.ID(fixture.source.ID).Cols("authentication", "method", "mfa").Update(fixture.source); err != nil {
				t.Fatal(err)
			}

			// 通过设备协议批准并验证凭证
			pending := fixture.begin(t)
			fixture.decide(t, fixture.claim(t, pending), true, 200)
			fixture.ready(t, pending)
			tokens := fixture.poll(t, pending, 200)

			signed, err := jwt.ParseSigned(tokens["id_token"].(string), []jose.SignatureAlgorithm{jose.RS256})

			if err != nil {
				t.Fatal(err)
			}

			var claims struct {
				AMR []string `json:"amr"`
			}

			if err := signed.Claims(fixture.key, &claims); err != nil || !slices.Equal(claims.AMR, test.amr) {
				t.Fatal("signed authentication references differ from the verified factors", claims.AMR, err)
			}

			fixture.userinfo(t, tokens["access_token"].(string), 200)
			fixture.refresh(t, tokens["refresh_token"].(string), 200)
		})
	}
}
