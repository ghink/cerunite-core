package handler

import (
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
)

// TestDeviceApprovalRetainsRecentAuthentication 在轮询时，如果认证年龄窗口已过，则保持批准有效
func TestDeviceApprovalRetainsRecentAuthentication(t *testing.T) {
	base := newBoundaryFixture(t)
	enableDeviceTest(t, true)

	for _, window := range []string{"global", "application"} {
		t.Run(window, func(t *testing.T) {
			resetDeviceRate(t)
			fixture := newDeviceFixture(t, base.app, &base.key.PublicKey, window)
			age := 9*time.Minute + 30*time.Second

			if window == "application" {
				age = 30 * time.Second
				deviceTestExec(t, "UPDATE oidc_clients SET max_session_age_seconds=60,device_version=device_version+1 WHERE id=?", fixture.client.ID)
			}

			sourceTime := time.Now().UTC().Add(-age).Truncate(time.Microsecond)
			deviceTestExec(t, "UPDATE sessions SET auth_time=? WHERE id=?", sourceTime.Format(time.RFC3339Nano), fixture.source.ID)
			pending := fixture.begin(t)
			fixture.decide(t, fixture.claim(t, pending), true, 200)
			hash := security.Digest(pending["device_code"].(string))
			var recorded bool

			if err := database.E.DB().QueryRow("SELECT approved_at IS NOT NULL FROM oidc_device_authorisations WHERE code_hash=$1", hash).Scan(
				&recorded,
			); err != nil || !recorded {
				t.Fatal("approval did not retain its authentication decision", err)
			}

			// 推进完整的存储批准时间表，无需等待十分钟的窗口期
			deviceTestExec(t, "UPDATE sessions SET auth_time=auth_time-interval '1 minute' WHERE id=?", fixture.source.ID)
			deviceTestExec(t, `UPDATE oidc_device_authorisations SET auth_time=auth_time-interval '1 minute', approved_at=approved_at-interval '1 minute',
    created_at=created_at-interval '1 minute',expires_at=expires_at-interval '1 minute' WHERE code_hash=?`, hash)
			fixture.ready(t, pending)
			tokens := fixture.poll(t, pending, 200)
			fixture.userinfo(t, tokens["access_token"].(string), 200)
			fixture.refresh(t, tokens["refresh_token"].(string), 200)
			var issuedTime time.Time

			if err := database.E.DB().QueryRow(`SELECT s.auth_time FROM sessions s JOIN oidc_device_authorisations d ON d.session_id=s.id
    WHERE d.code_hash=$1`, hash).Scan(&issuedTime); err != nil || !issuedTime.Equal(sourceTime.Add(-time.Minute)) {
				t.Fatal("redemption replaced the original authentication time", issuedTime, err)
			}
		})
	}

	resetDeviceRate(t)
}

// TestDeviceApprovalStillRequiresLiveAuthority 在获得授权同意后，拒绝已更改的快照并撤销权限
func TestDeviceApprovalStillRequiresLiveAuthority(t *testing.T) {
	base := newBoundaryFixture(t)
	enableDeviceTest(t, true)

	for _, change := range []string{
		"authentication time",
		"MFA removed",
		"second factor changed with identical AMR",
		"missing approval",
		"application epoch",
		"policy epoch",
	} {
		t.Run(change, func(t *testing.T) {
			resetDeviceRate(t)
			fixture := newDeviceFixture(t, base.app, &base.key.PublicKey, change)
			pending := fixture.begin(t)
			fixture.decide(t, fixture.claim(t, pending), true, 200)
			expected := "access_denied"

			// 在用户批准请求后，更改记录的权限
			switch change {
			case "authentication time":
				deviceTestExec(t, "UPDATE sessions SET auth_time=auth_time+interval '1 second' WHERE id=?", fixture.source.ID)
			case "MFA removed":
				deviceTestExec(t, "UPDATE sessions SET authentication=authentication - 'second',mfa=false WHERE id=?", fixture.source.ID)
			case "second factor changed with identical AMR":
				deviceTestExec(t, "UPDATE sessions SET authentication=jsonb_set(authentication,'{second}','\"recovery_code\"') WHERE id=?", fixture.source.ID)
			case "missing approval":
				deviceTestExec(t, "UPDATE oidc_device_authorisations SET approved_at=NULL WHERE code_hash=?", security.Digest(pending["device_code"].(string)))
			case "application epoch":
				deviceTestExec(t, "UPDATE oidc_clients SET access_token_seconds=access_token_seconds+1,device_version=device_version+1 WHERE id=?", fixture.client.ID)
				expected = "invalid_grant"
			case "policy epoch":
				enableDeviceTest(t, false)
				enableDeviceTest(t, true)
				expected = "invalid_grant"
			}

			fixture.ready(t, pending)
			assertDeviceError(t, fixture.poll(t, pending, 400), expected)
		})
	}

	resetDeviceRate(t)
}

// TestDeviceConsentRejectsStaleAuthentication 在记录批准之前，需要最近的凭证
func TestDeviceConsentRejectsStaleAuthentication(t *testing.T) {
	base := newBoundaryFixture(t)
	enableDeviceTest(t, true)
	resetDeviceRate(t)
	defer resetDeviceRate(t)
	fixture := newDeviceFixture(t, base.app, &base.key.PublicKey, "stale consent")
	deviceTestExec(t, "UPDATE sessions SET auth_time=now()-interval '11 minutes' WHERE id=?", fixture.source.ID)
	pending := fixture.begin(t)
	fixture.decide(t, fixture.claim(t, pending), true, 403)
	var untouched bool

	if err := database.E.DB().QueryRow("SELECT status='pending' AND approved_at IS NULL FROM oidc_device_authorisations WHERE code_hash=$1",
		security.Digest(pending["device_code"].(string))).Scan(&untouched); err != nil || !untouched {
		t.Fatal("stale consent recorded approval authority", err)
	}
}
