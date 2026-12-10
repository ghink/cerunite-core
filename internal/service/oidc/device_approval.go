package oidc

import (
	"git.ghink.net/ghink/cerunite-core/internal/model"
)

// deviceApprovedSource 在检查实时身份验证快照的同时，保留授权同意时的年龄决定
func deviceApprovedSource(grant *deviceAuthorisation, source *model.Session, user *model.User, client *model.Client) bool {
	if grant.ApprovedAt == nil || grant.AuthTime == nil || !grant.AuthTime.Equal(source.AuthTime) {
		return false
	}

	if !grant.Proof.Valid() || grant.Proof != source.Proof {
		return false
	}

	return !user.MustChangePassword && (!(client.RequireMFA || user.TOTPSecret != "") || source.Proof.HasMFA())
}
