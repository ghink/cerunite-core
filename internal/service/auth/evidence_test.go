package auth

import (
	"context"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model"
)

// TestVerifiedFactorKinds 保留所使用的验证因素类型，并拒绝重放
func TestVerifiedFactorKinds(t *testing.T) {
	for _, factor := range []model.AuthenticationFactor{model.FactorTOTP, model.FactorRecoveryCode} {
		t.Run(string(factor), func(t *testing.T) {
			fixture := newVerificationFixture(t)
			code := fixture.recovery

			if factor == model.FactorTOTP {
				code = fixture.totpCode(t)
			}

			verified, err := VerifyFactor(context.Background(), fixture.user, code)

			if err != nil || verified != factor {
				t.Fatal("verification lost the consumed factor kind", verified, err)
			}

			if replay, err := VerifyFactor(context.Background(), fixture.user, code); replay != "" || err != nil {
				t.Fatal("consumed factor acquired another proof", err)
			}
		})
	}
}

// TestEvidencePreservesSourceProof 在提升过程中保持支持来源和验证因素的归属
func TestEvidencePreservesSourceProof(t *testing.T) {
	proof := model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, TemporaryPassword: true, TOTPPaused: true}
	source := &model.Session{Proof: proof, Method: "passkey", MFA: true}
	added := AdditionalFactorEvidence(source, model.FactorRecoveryCode)
	expected := proof
	expected.Second = model.FactorRecoveryCode

	if !added.valid() || added.Source != AddedSecondFactor || added.Proof != expected || source.Proof != proof {
		t.Fatal("additional factor replaced or mutated original proof")
	}

	recent := RecentEvidence(source)

	if recent.Proof != proof || recent.Source != RecentAuthentication || recent.Proof.HasMFA() {
		t.Fatal("display metadata became inherited verification")
	}

	if (AuthenticationEvidence{Proof: proof, Source: 9}).valid() || (AuthenticationEvidence{Proof: proof, Source: AddedSecondFactor}).valid() {
		t.Fatal("unsupported issuance source accepted")
	}
}

// TestFreshPasskeyEvidenceRequiresStoredCredential 验证仅使用验证因素标签无法生成会话
func TestFreshPasskeyEvidenceRequiresStoredCredential(t *testing.T) {
	if PrimaryEvidence(model.FactorPasskey).valid() || verifiedPasskeyEvidence("").valid() {
		t.Fatal("fresh passkey evidence was accepted without its stored credential")
	}
	verified := verifiedPasskeyEvidence("fixture-credential")
	if !verified.valid() || !RecentEvidence(&model.Session{Proof: verified.Proof}).valid() {
		t.Fatal("verified passkey or inherited passkey evidence was rejected")
	}
}
