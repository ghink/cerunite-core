package oidc

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model"
)

// TestMaximumAuthenticationAge 比较请求指定的秒数并保留小数精度
func TestMaximumAuthenticationAge(t *testing.T) {
	now := time.Now()
	session := &model.Session{AuthTime: now, Proof: model.NewAuthenticationProof(model.FactorPassword)}
	request := &Request{CreatedAt: now}

	for _, test := range []struct {
		maximum uint
		elapsed time.Duration
		expired bool
	}{
		{0, time.Second, false},
		{1, time.Second, false},
		{1, time.Second + time.Nanosecond, true},
		{^uint(0), time.Hour, false},
	} {
		request.Auth.MaxAge = &test.maximum
		if request.needsLoginAt(session, now.Add(test.elapsed)) != test.expired {
			t.Fatalf("unexpected authentication decision at %s with maximum %d", test.elapsed, test.maximum)
		}
	}

	// 后续请求的最大次数为零时，需要新的身份验证
	zero := uint(0)
	request.Auth.MaxAge, request.CreatedAt = &zero, now.Add(time.Nanosecond)
	if !request.needsLoginAt(session, now.Add(time.Second)) {
		t.Fatal("zero maximum accepted authentication before the request")
	}
}

// TestProtocolProofIgnoresPresentation 验证认证强度只依据已核验的因素，引用数量和显示设置均不参与判断
func TestProtocolProofIgnoresPresentation(t *testing.T) {
	for _, test := range []struct {
		name  string
		proof model.AuthenticationProof
		mfa   bool
	}{
		{"SMS", model.NewAuthenticationProof(model.FactorSMSCode), false},
		{"passkey presence", model.NewAuthenticationProof(model.FactorPasskey), false},
		{"verified passkey", model.AuthenticationProof{Version: 1, Primary: model.FactorPasskey, UserVerified: true}, true},
		{"recovery", model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, Second: model.FactorRecoveryCode}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := &Request{Proof: test.proof, AMR: []string{"unverified", "mfa"}}
			grant := &TokenData{Proof: test.proof, AMR: []string{"unverified", "mfa"}}

			if (request.GetACR() == "urn:cerunite:acr:mfa") != test.mfa || !slices.Equal(
				request.GetAMR(),
				test.proof.AMR(),
			) || !slices.Equal(grant.GetAMR(), test.proof.AMR()) {
				t.Fatal("protocol assurance followed presentation data")
			}
		})
	}
}

// TestLegacyGrantsHaveNoProof 拒绝缓存的授权和仅包含旧标签的授权授予
func TestLegacyGrantsHaveNoProof(t *testing.T) {
	var request Request
	var grant TokenData
	raw := []byte(`{"Subject":"user","Complete":true,"AMR":["password","mfa"]}`)

	if err := json.Unmarshal(raw, &request); err != nil {
		t.Fatal(err)
	}

	if err := json.Unmarshal(raw, &grant); err != nil {
		t.Fatal(err)
	}

	if _, err := tokenData(&request); err == nil {
		t.Fatal("legacy authorisation issued a token")
	}

	if _, err := tokenData(&grant); err == nil {
		t.Fatal("legacy refresh acquired new authority")
	}
}

// TestDeviceProofDistinguishesEquivalentReferences 验证即使协议中的 AMR 值相同，也必须逐项核对实际的验证因素
func TestDeviceProofDistinguishesEquivalentReferences(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	proof := model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, Second: model.FactorTOTP}
	source := &model.Session{Proof: proof, AuthTime: now, Method: "password", MFA: true}
	grant := &deviceAuthorisation{Proof: proof, AuthTime: &now, ApprovedAt: &now, AMR: []string{"password", "mfa"}}
	user, client := &model.User{}, &model.Client{}

	if !deviceApprovedSource(grant, source, user, client) {
		t.Fatal("unchanged source rejected")
	}

	source.Proof.Second = model.FactorRecoveryCode

	if !slices.Equal(grant.Proof.AMR(), source.Proof.AMR()) || deviceApprovedSource(grant, source, user, client) {
		t.Fatal("matching reference arrays concealed a changed factor")
	}

	raw, err := json.Marshal(source.Proof)

	if err != nil {
		t.Fatal(err)
	}

	data := &TokenData{Proof: proof, AuthTime: now}

	if matchesGrantProof(string(raw), now, data) {
		t.Fatal("derived grant accepted a different factor")
	}
}
