package auth

import (
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/model"
)

// VerificationSource 选择在会话创建时所需的新的或继承的证据
type VerificationSource uint8

const (
	// FreshAuthentication 使用新验证过的主凭据
	FreshAuthentication VerificationSource = iota
	// AddedSecondFactor 保留当前的主要凭证，并添加一个新的经过验证的验证因素
	AddedSecondFactor
	// RecentAuthentication 保留最近一次完全验证的源会话
	RecentAuthentication
)

// AuthenticationEvidence 携带已验证的因素及其事务发行要求
type AuthenticationEvidence struct {
	// Proof 包含要持久保存在替换会话中的验证因素
	Proof model.AuthenticationProof
	// Source 选择必须重新验证的当前会话证据
	Source VerificationSource
	// verifiedPasskeyID 标识一个已保存断言和计数器凭据
	verifiedPasskeyID string
}

// PrimaryEvidence 为已验证的一个主要验证因素收集新的证据
func PrimaryEvidence(primary model.AuthenticationFactor) AuthenticationEvidence {
	return AuthenticationEvidence{Proof: model.NewAuthenticationProof(primary)}
}

// AdditionalFactorEvidence 在添加了刚刚验证的验证因素的同时，保留原始凭证
func AdditionalFactorEvidence(session *model.Session, factor model.AuthenticationFactor) AuthenticationEvidence {
	proof := session.Proof
	proof.Second = factor
	return AuthenticationEvidence{Proof: proof, Source: AddedSecondFactor}
}

// RecentEvidence 携带源会话的凭证，但不进行新的验证
func RecentEvidence(session *model.Session) AuthenticationEvidence {
	return AuthenticationEvidence{Proof: session.Proof, Source: RecentAuthentication}
}

// verifiedPasskeyEvidence 验证该断言的存在性以及用户验证情况
func verifiedPasskeyEvidence(credentialID string) AuthenticationEvidence {
	proof := PrimaryEvidence(model.FactorPasskey)
	proof.Proof.UserVerified = true
	proof.verifiedPasskeyID = credentialID
	return proof
}

// valid 验证凭证结构及允许的发行权限来源
func (evidence AuthenticationEvidence) valid() bool {
	if evidence.Source == FreshAuthentication && evidence.Proof.Primary == model.FactorPasskey &&
		(evidence.verifiedPasskeyID == "" || !evidence.Proof.UserVerified) {
		return false
	}
	return evidence.Proof.Valid() && evidence.Source <= RecentAuthentication &&
		(evidence.Source != AddedSecondFactor || evidence.Proof.Second != "")
}

// ContactProof 记录经过验证的规范化联系人的投递渠道
func ContactProof(identifier string) model.AuthenticationProof {
	if strings.Contains(identifier, "@") {
		return model.NewAuthenticationProof(model.FactorEmailCode)
	}

	return model.NewAuthenticationProof(model.FactorSMSCode)
}
