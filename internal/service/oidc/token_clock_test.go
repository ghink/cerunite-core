package oidc

// cspell:ignore catalog

import (
	"net/http"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"go.gh.ink/json"
	"go.gh.ink/toolbox/data"
)

// skewDatabaseClock 在隔离的数据库模式中，将应用程序后的 wall-clock 读取操作进行迁移
func skewDatabaseClock(t *testing.T, f *issuanceFixture) {
	t.Helper()
	f.engine.SetMaxOpenConns(1)
	for _, name := range []string{"clock_timestamp", "now"} {
		query := data.StrConcat("CREATE FUNCTION ", f.schema, ".", name, "() RETURNS timestamptz LANGUAGE SQL RETURN pg_catalog.", name, "() - interval '2 days'")
		if _, err := f.engine.Exec(query); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.engine.Exec(data.StrConcat("SET search_path TO ", f.schema, ", pg_catalog")); err != nil {
		t.Fatal(err)
	}
}

// TestCodeExpiryUsesDatabaseClock 测量数据库时钟上的完整交换窗口
func TestCodeExpiryUsesDatabaseClock(t *testing.T) {
	f := newIssuanceFixture(t)
	grant := newGrantFixture(t, f.engine)
	skewDatabaseClock(t, f)

	raw, err := json.Marshal(&grant.request)
	if err != nil {
		t.Fatal(err)
	}
	const insert = "INSERT INTO oidc_requests(id,data,expires_at) VALUES(?,?,clock_timestamp()+interval '10 minutes')"
	if _, err = f.engine.Exec(insert, grant.request.ID, string(raw)); err != nil {
		t.Fatal(err)
	}
	code := security.Token()
	if err = f.storage.SaveAuthCode(f.ctx, grant.request.ID, code); err != nil {
		t.Fatal(err)
	}

	var seconds float64
	const query = "SELECT extract(epoch from expires_at-clock_timestamp()) FROM oidc_codes WHERE hash=$1"
	if err = f.engine.DB().QueryRow(query, security.Digest(code)).Scan(&seconds); err != nil || seconds < 55 || seconds > 60 {
		t.Fatal("code lifetime did not use the database clock", seconds, err)
	}
	if _, err = f.storage.AuthRequestByCode(f.ctx, code); err != nil {
		t.Fatal("issued code was not live on the database clock", err)
	}
}

// TestTokenExpiryUsesDatabaseClock 检查存储的截止日期和广告中的生命周期，以应对时钟偏差问题
func TestTokenExpiryUsesDatabaseClock(t *testing.T) {
	f := newIssuanceFixture(t)
	configureTokenExchangeIssuer(t)
	grant := newGrantFixture(t, f.engine)
	const accessSeconds = 180
	if _, err := f.engine.Exec("UPDATE oidc_clients SET access_token_seconds=?,refresh_token_days=1 WHERE id=?", accessSeconds, grant.client.ID); err != nil {
		t.Fatal(err)
	}
	skewDatabaseClock(t, f)

	// 在应用时钟的计时下，使用数据库时钟发放凭据
	id, expiry, err := f.storage.CreateAccessToken(f.ctx, &grant.request)
	if err != nil {
		t.Fatal(err)
	}

	var hours float64
	const rpDeadline = "SELECT extract(epoch from expires_at-clock_timestamp())/3600 FROM oidc_rp_sessions WHERE sid=$1"
	if err = f.engine.DB().QueryRow(rpDeadline, grant.request.LogoutSessionID).Scan(&hours); err != nil || hours < 2159 || hours > 2160 {
		t.Fatal("relying-party session lifetime did not use the database clock", hours, err)
	}
	assertAccessLifetime(t, f, grant, id, expiry, accessSeconds)
	id, refresh, expiry, err := f.storage.CreateAccessAndRefreshTokens(f.ctx, &grant.request, "")
	if err != nil {
		t.Fatal(err)
	}
	issued := assertAccessLifetime(t, f, grant, id, expiry, accessSeconds)
	const deadline = "SELECT expires_at FROM oidc_refresh WHERE hash=$1"
	var original time.Time
	if err = f.engine.DB().QueryRow(deadline, security.Digest(refresh)).Scan(&original); err != nil || original.Sub(issued) != 24*time.Hour {
		t.Fatal("refresh lifetime did not use the database issuance time", err)
	}

	// 确认刷新会保持原有的绝对截止日期
	response := requestRefreshToken(t, grant.client.ID, refresh)
	var tokens protocol.AccessTokenResponse
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &tokens) != nil || tokens.ExpiresIn != accessSeconds {
		t.Fatalf("refresh returned status %d and lifetime %d", response.Code, tokens.ExpiresIn)
	}
	var rotated time.Time
	if err = f.engine.DB().QueryRow(deadline, security.Digest(tokens.RefreshToken)).Scan(&rotated); err != nil || !rotated.Equal(original) {
		t.Fatal("refresh rotation changed the absolute grant deadline", err)
	}
}

// assertAccessLifetime 验证一个实时凭据是否拥有从数据库发布时间开始的配置生命周期
func assertAccessLifetime(t *testing.T, f *issuanceFixture, grant grantFixture, id string, expiry time.Time, seconds int) time.Time {
	t.Helper()
	raw, stored, err := repository.ReadLiveAccessToken(f.ctx, f.engine.DB().DB, id, grant.user.UID)
	var data TokenData
	if err != nil || json.Unmarshal([]byte(raw), &data) != nil || !stored.Equal(expiry) || !expiry.Before(time.Now()) ||
		stored.Sub(data.IssuedAt) != time.Duration(seconds)*time.Second {
		t.Fatal("access lifetime did not use the database issuance time", err)
	}
	return data.IssuedAt
}
