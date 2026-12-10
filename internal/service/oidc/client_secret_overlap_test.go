package oidc

import (
	"context"
	"database/sql/driver"
	"encoding/base64"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"go.gh.ink/toolbox/data"
)

// TestLockedClientSecretOverlapRechecksExpiry 验证在初步客户端认证时使用的凭据
func TestLockedClientSecretOverlapRechecksExpiry(t *testing.T) {
	now := time.Now().Add(-48 * time.Hour).Truncate(time.Microsecond)
	deadline := now.Add(time.Minute)
	engine := testutil.SQLEngine(t, testutil.SQLFixture{
		Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
			return testutil.SQLRows([]string{"clock"}, []driver.Value{now.UnixMicro()}), nil
		},
	})
	db := engine.DB().DB

	client := &grantClient{kind: "confidential", secretHash: "current", previousSecretHash: "previous", previousSecretEnd: &deadline}
	snapshot := &clientAuthentication{ID: "application", Hash: "previous"}
	ctx := withProtocolState(context.Background(), protocolRequestState{client: snapshot})
	if err := bindLockedClientSecret(ctx, db, client, snapshot.ID); err != nil || !snapshot.expires.Equal(deadline) {
		t.Fatal("locked grant lost the previous credential's deadline", err)
	}
	if err := checkClientSecretDeadline(ctx, db); err != nil {
		t.Fatal("a previous client credential was rejected before its database deadline", err)
	}

	now = deadline
	if err := checkClientSecretDeadline(ctx, db); err == nil {
		t.Fatal("a previous client credential expired during grant persistence")
	}
	if err := bindLockedClientSecret(ctx, db, client, snapshot.ID); err == nil {
		t.Fatal("locked grant accepted a previously authenticated expired credential")
	}
	snapshot.Hash = "current"
	if err := bindLockedClientSecret(ctx, db, client, snapshot.ID); err != nil || !snapshot.expires.IsZero() {
		t.Fatal("current credential inherited an overlap limit", err)
	}
}

// TestLegacyImpersonationPolicyStampRetainsAuthority 验证在轮换过程中对先前序列化投影的检查
func TestLegacyImpersonationPolicyStampRetainsAuthority(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	if err := security.Init(key, 1); err != nil {
		t.Fatal(err)
	}
	client := model.Client{ID: "application", Kind: "confidential", ApplicationType: "traditional_web", SecretHash: "previous", DeviceVersion: 3}
	prior := data.StrConcat(
		`["impersonation-client/v2",{"id":"application","kind":"confidential","application_type":"traditional_web",`,
		`"dynamic":false,"secret_hash":"previous","disabled":false,"redirects":[],"logout_redirects":[],"allowed_scopes":[],`,
		`"access_token_seconds":0,"id_token_seconds":0,"refresh_token_days":0,"max_session_age_seconds":0,"allow_without_pkce":false,`,
		`"require_mfa":false,"allow_device_authorization":false,"allow_impersonation":false,"frontchannel_logout_uri":"",`,
		`"frontchannel_logout_session_required":false,"frontchannel_logout_version":0,"backchannel_logout_uri":"",`,
		`"backchannel_logout_session_required":false,"logout_version":0},3]`,
	)
	stored := testutil.Must(security.MAC(prior))
	current := testutil.Must(impersonationClientStamp(&client))
	client.SecretHash, client.PreviousSecretHash = "current", client.SecretHash

	if !testutil.Must(matchesImpersonationClientStamp(&client, stored)) || !testutil.Must(matchesImpersonationClientStamp(&client, current)) {
		t.Fatal("client secret rotation invalidated unchanged impersonation policy")
	}
	client.AllowImpersonation = true
	if testutil.Must(matchesImpersonationClientStamp(&client, stored)) || testutil.Must(matchesImpersonationClientStamp(&client, current)) {
		t.Fatal("an application policy change left an earlier ticket valid")
	}
}
