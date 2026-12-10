package oidc

import (
	"encoding/base64"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model"

	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
)

// TestAuthorisationProofPolicy 验证各应用配置中的凭证要求
func TestAuthorisationProofPolicy(t *testing.T) {
	proof := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	cases := []struct {
		name              string
		kind              string
		optional, dynamic bool
		challenge, method string
		want              bool
	}{
		{name: "public missing proof", kind: "public"},
		{name: "public cannot opt out", kind: "public", optional: true},
		{name: "strict backend missing proof", kind: "confidential"},
		{name: "traditional backend without proof", kind: "confidential", optional: true, want: true},
		{name: "dynamic cannot opt out", kind: "confidential", optional: true, dynamic: true},
		{name: "public S256", kind: "public", challenge: proof, method: "S256", want: true},
		{name: "traditional S256", kind: "confidential", optional: true, challenge: proof, method: "S256", want: true},
		{name: "plain rejected", kind: "confidential", optional: true, challenge: proof, method: "plain"},
		{name: "partial method rejected", kind: "confidential", optional: true, method: "S256"},
		{name: "partial challenge rejected", kind: "confidential", optional: true, challenge: proof},
		{name: "malformed rejected", kind: "confidential", optional: true, challenge: "!invalid", method: "S256"},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			request := &protocol.AuthRequest{CodeChallenge: test.challenge, CodeChallengeMethod: protocol.CodeChallengeMethod(test.method)}
			client := model.Client{Kind: test.kind, AllowWithoutPKCE: test.optional, Dynamic: test.dynamic}
			if got := validAuthorisationProof(request, client); got != test.want {
				t.Fatalf("proof accepted=%v want=%v", got, test.want)
			}
		})
	}
}

// TestAbsentCodeChallenge 在令牌交换过程中，如果凭证不存在，则凭证仍然不存在
func TestAbsentCodeChallenge(t *testing.T) {
	request := &Request{Auth: protocol.AuthRequest{}}
	if request.GetCodeChallenge() != nil {
		t.Fatal("absent proof returned a challenge")
	}
}
