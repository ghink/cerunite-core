package model

import (
	"encoding/json"
	"slices"
	"testing"
)

// TestAuthenticationProofReferences 使验证因素与引用计数和显示文本相互独立
func TestAuthenticationProofReferences(t *testing.T) {
	for _, test := range []struct {
		name  string
		proof AuthenticationProof
		amr   []string
		mfa   bool
	}{
		{"password", AuthenticationProof{Version: 1, Primary: FactorPassword}, []string{"pwd"}, false},
		{"SMS", AuthenticationProof{Version: 1, Primary: FactorSMSCode}, []string{"otp", "sms"}, false},
		{"email link", AuthenticationProof{Version: 1, Primary: FactorEmailLink}, []string{"otp"}, false},
		{"password and TOTP", AuthenticationProof{Version: 1, Primary: FactorPassword, Second: FactorTOTP}, []string{"pwd", "otp", "mfa"}, true},
		{"email and recovery", AuthenticationProof{Version: 1, Primary: FactorEmailCode, Second: FactorRecoveryCode}, []string{"otp", "mfa"}, true},
		{"passkey presence", AuthenticationProof{Version: 1, Primary: FactorPasskey}, []string{"pop", "user"}, false},
		{"verified passkey", AuthenticationProof{Version: 1, Primary: FactorPasskey, UserVerified: true}, []string{"pop", "user", "mfa"}, true},

		{"temporary password", AuthenticationProof{Version: 1, Primary: FactorPassword, TemporaryPassword: true, TOTPPaused: true}, []string{"pwd"}, false},
		{
			"support elevation",
			AuthenticationProof{Version: 1, Primary: FactorPassword, Second: FactorTOTP, TemporaryPassword: true, TOTPPaused: true},
			[]string{"pwd", "otp", "mfa"},
			true,
		},

		{"native identity", AuthenticationProof{Version: 1, Primary: FactorWeChat}, []string{}, false},
		{"delegation", AuthenticationProof{Version: 1, Primary: FactorDelegation}, []string{}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if !test.proof.Valid() || test.proof.HasMFA() != test.mfa || !slices.Equal(test.proof.AMR(), test.amr) {
				t.Fatal("proof changed verified assurance or protocol references")
			}

			if test.proof.Primary == FactorPasskey && (slices.Contains(test.proof.AMR(), "hwk") || slices.Contains(test.proof.AMR(), "swk")) {
				t.Fatal("generic passkey asserted an unobserved key-storage mechanism")
			}
		})
	}
}

// TestAuthenticationProofRejectsInvalidState 拒绝旧的标签和不一致的声明验证因素
func TestAuthenticationProofRejectsInvalidState(t *testing.T) {
	for _, proof := range []AuthenticationProof{
		{}, {Version: 2, Primary: FactorPassword}, {Version: 1, Primary: "password+totp"},
		{Version: 1, Primary: FactorRecoveryCode}, {Version: 1, Primary: FactorEmailCode, TemporaryPassword: true},
		{Version: 1, Primary: FactorPassword, UserVerified: true}, {Version: 1, Primary: FactorPassword, Second: FactorPasskey},
		{Version: 1, Primary: FactorDelegation, Second: FactorTOTP},
	} {
		if proof.Valid() || proof.HasMFA() || len(proof.AMR()) != 0 || proof.Method() != "" {
			t.Fatal("invalid proof acquired authentication authority")
		}
	}

	var legacy AuthenticationProof

	if err := json.Unmarshal([]byte(`{"Method":"password+totp","MFA":true}`), &legacy); err != nil {
		t.Fatal(err)
	}

	if legacy.Valid() || legacy.HasMFA() {
		t.Fatal("legacy display fields became verified factors")
	}
}

// TestAuthenticationProofDistinguishesRecovery 尽管协议引用相同，仍保留验证因素的来源
func TestAuthenticationProofDistinguishesRecovery(t *testing.T) {
	totp := NewAuthenticationProof(FactorPassword)
	totp.Second = FactorTOTP
	recovery := totp
	recovery.Second = FactorRecoveryCode

	if !slices.Equal(totp.AMR(), recovery.AMR()) || totp == recovery || totp.Method() == recovery.Method() {
		t.Fatal("factor provenance became indistinguishable")
	}

	recovery.TemporaryPassword = true
	recovery.TOTPPaused = true
	raw, err := json.Marshal(recovery)

	if err != nil {
		t.Fatal(err)
	}

	var restored AuthenticationProof

	if err = json.Unmarshal(raw, &restored); err != nil || restored != recovery || !restored.HasSupport() {
		t.Fatal("stored proof lost support provenance", err)
	}
}
