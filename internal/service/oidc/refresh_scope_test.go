package oidc

import (
	stdjson "encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	"github.com/zitadel/oidc/v3/pkg/op"
	"go.gh.ink/json"
)

// TestRefreshScopeSelection 将调用者和返回的部分与持久权限分离
func TestRefreshScopeSelection(t *testing.T) {
	original := []string{"openid", "profile", "offline_access"}
	data := &TokenData{Proof: model.NewAuthenticationProof(model.FactorPassword), Scopes: slices.Clone(original)}
	selected := []string{"openid"}
	data.SetCurrentScopes(selected)
	selected[0] = "email"
	returned := data.GetScopes()
	returned[0] = "address"

	if !slices.Equal(data.Scopes, original) || !slices.Equal(data.GetScopes(), []string{"openid"}) {
		t.Fatal("current scope changed the original authority or retained a caller alias")
	}

	data.SetCurrentScopes(nil)

	if len(data.GetScopes()) != 0 || !slices.Equal(data.Scopes, original) {
		t.Fatal("explicit empty selection replaced the original grant")
	}

	fresh := &TokenData{Proof: model.NewAuthenticationProof(model.FactorPassword), Scopes: slices.Clone(original)}
	fresh.GetScopes()[0] = "email"

	if !slices.Equal(fresh.Scopes, original) {
		t.Fatal("default selection exposed the original scope slice")
	}
}

// TestRefreshScopeEncoding 存储减少访问声明以及完整的替换刷新授权
func TestRefreshScopeEncoding(t *testing.T) {
	original := []string{"openid", "profile", "offline_access"}
	data := &TokenData{Proof: model.NewAuthenticationProof(model.FactorPassword), Scopes: original, Subject: "fixture-subject", Family: "fixture-family"}
	data.SetCurrentScopes([]string{"openid"})
	accessRaw, err := encodeAccessToken(data)

	if err != nil {
		t.Fatal(err)
	}

	refreshRaw, err := encodeTokenData(data)

	if err != nil {
		t.Fatal(err)
	}

	var access, refresh TokenData

	if err := json.Unmarshal(accessRaw, &access); err != nil {
		t.Fatal(err)
	}

	if err := json.Unmarshal(refreshRaw, &refresh); err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(access.GetScopes(), []string{"openid"}) || !slices.Equal(refresh.GetScopes(), original) {
		t.Fatal("persisted access selection and refresh authority were not separated")
	}

	if access.Subject != data.Subject || refresh.Family != data.Family {
		t.Fatal("scope selection changed grant provenance")
	}
}

// TestRefreshScopeCopy 在创建发行证据时，同时拥有两个作用域片段
func TestRefreshScopeCopy(t *testing.T) {
	data := &TokenData{Proof: model.NewAuthenticationProof(model.FactorPassword), Scopes: []string{"openid", "profile"}}
	data.SetCurrentScopes([]string{"openid"})
	copy, err := tokenData(data)

	if err != nil {
		t.Fatal(err)
	}

	data.Scopes[0] = "email"
	data.SetCurrentScopes([]string{"profile"})

	if !slices.Equal(copy.Scopes, []string{"openid", "profile"}) || !slices.Equal(copy.GetScopes(), []string{"openid"}) {
		t.Fatal("issuance copy retained mutable caller scope state")
	}
}

// TestRefreshScopeValidation 验证真实提供方子集并忽略作用域行为
func TestRefreshScopeValidation(t *testing.T) {
	original := []string{"openid", "profile", "offline_access"}

	for _, scenario := range []struct {
		name   string
		scopes []string
		valid  bool
	}{
		{name: "omitted", valid: true},
		{name: "narrowed", scopes: []string{"openid"}, valid: true},
		{name: "original", scopes: original, valid: true},
		{name: "outside original", scopes: []string{"openid", "email"}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			data := &TokenData{Proof: model.NewAuthenticationProof(model.FactorPassword), Scopes: slices.Clone(original)}
			err := op.ValidateRefreshTokenScopes(scenario.scopes, data)

			if (err == nil) != scenario.valid || !slices.Equal(data.Scopes, original) {
				t.Fatal("provider validation changed original authority or accepted an invalid scope")
			}

			wanted := scenario.scopes

			if len(wanted) == 0 || !scenario.valid {
				wanted = original
			}

			if !slices.Equal(data.GetScopes(), wanted) {
				t.Fatal("provider validation did not select the expected access scope")
			}
		})
	}
}

// TestRefreshScopeEncodingFailure 保留中央应用错误背后的编码器原因
func TestRefreshScopeEncodingFailure(t *testing.T) {
	data := &TokenData{AuthTime: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)}
	_, cause := json.Marshal(data)
	_, err := encodeTokenData(data)
	var marshaler *stdjson.MarshalerError
	if cause == nil || !errors.Is(err, apperrors.ErrInternal) || !errors.As(err, &marshaler) {
		t.Fatal("token encoding failure lost its classification or cause")
	}
}
