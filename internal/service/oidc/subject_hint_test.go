package oidc

import (
	"context"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"go.gh.ink/toolbox/data"
)

// hintFixture 单独存储授权请求并记录授权同意
type hintFixture struct {
	request  string
	revision int64
	writes   int
	clock    time.Time
	expires  time.Time
	disabled bool
	revoked  bool
	maxAge   int64
	wait     time.Duration
}

// newHintFixture 安装一个独立的授权和授权同意数据库
func newHintFixture(t *testing.T) *hintFixture {
	t.Helper()
	f := &hintFixture{clock: time.Now().Add(-48 * time.Hour).UTC().Truncate(time.Microsecond)}
	previous := database.E

	// 返回固定的数据库时钟以及存储的客户端和授权同意信息
	database.E = testutil.SQLEngine(t, testutil.SQLFixture{
		Query: func(ctx context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
			switch {
			case strings.HasPrefix(query, "INSERT INTO audits"):
				return testutil.SQLRows([]string{"id", "created_at"}, []driver.Value{int64(1), f.clock}), nil
			case strings.Contains(query, "security_notice_events"):
				return testutil.SQLRows([]string{"settings", "email", "phone", "locale", "zone"}), nil
			case strings.Contains(query, "FOR SHARE"):
				return f.lockedAuthority(t, ctx, query), nil
			case strings.Contains(query, database.WallClockMicros):
				return testutil.SQLRows([]string{"clock"}, []driver.Value{f.clock.UnixMicro()}), nil
			case strings.Contains(query, "oidc_clients"):
				return testutil.SQLRows([]string{"id", "kind", "allowed_scopes"}, []driver.Value{"client", "public", `["openid"]`}), nil
			case strings.Contains(query, "consents"):
				return testutil.SQLRows([]string{"scopes"}, []driver.Value{`["openid"]`}), nil
			case strings.Contains(query, "oidc_requests"):
				return testutil.SQLRows([]string{"data", "revision"}, []driver.Value{f.request, f.revision}), nil

			default:
				t.Errorf("unexpected query: %s", query)
				return nil, driver.ErrSkip
			}
		},
		Exec: func(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
			f.writes++
			if strings.HasPrefix(query, `INSERT INTO "oidc_requests"`) {
				f.request = args[0].Value.(string)
				f.expires = args[1].Value.(time.Time)
			}
			if strings.HasPrefix(query, "UPDATE oidc_requests") {
				if args[3].Value != f.revision {
					return driver.RowsAffected(0), nil
				}

				f.request = args[0].Value.(string)
				f.revision++
			}
			return driver.RowsAffected(1), nil
		},
	})
	t.Cleanup(func() { database.E = previous })
	return f
}

// lockedAuthority 通过授权同意锁定返回所选的账号、应用或会话
func (f *hintFixture) lockedAuthority(t *testing.T, ctx context.Context, query string) driver.Rows {
	t.Helper()
	switch {
	case strings.Contains(query, "FROM users WHERE uid="):
		return testutil.SQLRows([]string{"id", "disabled"}, []driver.Value{browser(ctx).User.ID, false})
	case strings.Contains(query, "FROM oidc_clients WHERE"):
		values := []driver.Value{f.disabled, "public", "", "", nil, `["https://app.example/callback"]`,
			int64(600), int64(7), f.maxAge, false, `["openid"]`, false, "spa"}
		return testutil.SQLRows(make([]string, len(values)), values)

	case strings.Contains(query, "FROM sessions WHERE"):
		f.clock = f.clock.Add(f.wait)
		columns := []string{"auth_time", "authentication", "clock"}
		if f.revoked {
			return testutil.SQLRows(columns)
		}
		session := browser(ctx).Session
		proof := testutil.Must(json.Marshal(session.Proof))
		return testutil.SQLRows(columns, []driver.Value{session.AuthTime, string(proof), f.clock.UnixMicro()})
	}
	t.Fatal("unexpected consent lock", query)
	return nil
}

// TestConsentAgeAfterSessionLock 在等待源会话后，检查新调整的应用限制
func TestConsentAgeAfterSessionLock(t *testing.T) {
	f := newHintFixture(t)
	u, session, request := hintBrowser()
	session.AuthTime = f.clock
	session.ObserveDatabaseTime(f.clock)
	ctx := WithBrowser(context.Background(), session, u, security.Token())
	pending := &Request{ID: "pending", Auth: *request, CreatedAt: f.clock}
	f.maxAge, f.wait = 60, 61*time.Second

	err := (&Storage{}).Accept(ctx, pending, session, u)
	var rejected *protocol.Error
	if !errors.As(err, &rejected) || rejected.ErrorType != "login_required" || f.writes != 0 || pending.Done() {
		t.Fatal("expired account evidence changed the consent after the lock wait", err)
	}
}

// hintBrowser 创建实时账号会话和有效的授权请求
func hintBrowser() (*model.User, *model.Session, *protocol.AuthRequest) {
	u := &model.User{ID: "current", UID: "current12345"}
	s := &model.Session{
		Proof:     model.AuthenticationProof{Version: 1, Primary: model.FactorPassword},
		ID:        security.Token(),
		UserID:    u.ID,
		Method:    "password",
		AuthTime:  time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	}
	a := &protocol.AuthRequest{
		ClientID:            "client",
		RedirectURI:         "https://app.example/callback",
		Scopes:              []string{"openid"},
		ResponseType:        protocol.ResponseTypeCode,
		CodeChallenge:       security.Token(),
		CodeChallengeMethod: protocol.CodeChallengeMethodS256,
	}
	return u, s, a
}

// TestSubjectHintSilentAuthorisation 拒绝为不同账号进行默示认证
func TestSubjectHintSilentAuthorisation(t *testing.T) {
	for _, expected := range []string{"", "current12345", "hint12345678"} {
		t.Run(data.StrConcat("subject_", expected), func(t *testing.T) {
			f := newHintFixture(t)
			u, session, request := hintBrowser()
			request.Prompt = []string{protocol.PromptNone}
			ctx := WithBrowser(context.Background(), session, u, security.Token())
			result, err := (&Storage{}).CreateAuthRequest(ctx, request, expected)
			if expected == "hint12345678" {
				var failure *protocol.Error
				if !errors.As(err, &failure) || failure.ErrorType != "login_required" || f.writes != 0 {
					t.Fatal("silent account mismatch was not rejected before persistence", err)
				}
				return
			}
			if err != nil || !result.Done() || result.GetSubject() != u.UID || f.writes != 1 {
				t.Fatal("matching silent authentication failed", err)
			}
		})
	}
}

// TestSubjectHintInteractiveConsent 在请求存储和登录过程中保持预期的身份一致性
func TestSubjectHintInteractiveConsent(t *testing.T) {
	f := newHintFixture(t)
	u, session, request := hintBrowser()
	ctx := WithBrowser(context.Background(), session, u, security.Token())
	storage := new(Storage)
	result, err := storage.CreateAuthRequest(ctx, request, "hint12345678")
	if err != nil || result.Done() {
		t.Fatal("different account bypassed interactive authentication", err)
	}
	loaded, err := storage.Request(ctx, result.GetID())
	if err != nil || loaded.ExpectedSubject != "hint12345678" || !loaded.requiresAuthentication(session, u) {
		t.Fatal("stored request lost its expected identity", err)
	}
	if !loaded.CreatedAt.Equal(f.clock) || f.expires.Sub(f.clock) != 10*time.Minute {
		t.Fatal("browser request validity was not measured on the database clock")
	}
	writes := f.writes

	if err := storage.Accept(ctx, loaded, session, u); !errors.Is(err, apperrors.ErrInteractionAuthentication) || f.writes != writes {
		t.Fatal("different account consent was accepted", err)
	}
	u.UID = "hint12345678"
	stale := *loaded
	f.disabled = true
	if err := storage.Accept(ctx, loaded, session, u); err == nil || f.writes != writes {
		t.Fatal("disabled application changed the consent")
	}
	f.disabled, f.revoked = false, true
	if err := storage.Accept(ctx, loaded, session, u); err == nil || f.writes != writes {
		t.Fatal("revoked session changed the consent")
	}
	f.revoked = false
	if err := storage.Accept(ctx, loaded, session, u); err != nil || !loaded.Done() || loaded.Subject != u.UID {
		t.Fatal("matching account could not complete consent", err)
	}
	if err := storage.Accept(ctx, &stale, session, u); !errors.Is(err, apperrors.ErrInteractionConsumed) {
		t.Fatal("stale consent decision changed a newer revision", err)
	}
}

// TestSubjectHintIssuanceRejectsMismatches 拒绝已完成的请求，这些请求的身份不正确
func TestSubjectHintIssuanceRejectsMismatches(t *testing.T) {
	f := newHintFixture(t)
	u, session, request := hintBrowser()
	r := &Request{ID: "request", Auth: *request, ExpectedSubject: "hint12345678"}
	r.Authenticate(session, u)
	if r.Done() {
		t.Fatal("incorrect subject marked the request complete")
	}
	if _, err := tokenData(r); err == nil {
		t.Fatal("incorrect subject reached token issuance")
	}
	raw, err := json.Marshal(r)

	if err != nil {
		t.Fatal(err)
	}
	f.request = string(raw)
	if err := (&Storage{}).SaveAuthCode(context.Background(), r.ID, "code"); !errors.Is(err, apperrors.ErrInteractionIncomplete) || f.writes != 0 {
		t.Fatal("incorrect subject received an authorisation code", err)
	}
	r.ExpectedSubject, r.Auth.IDTokenHint = "", "previous-request-hint"
	if r.Done() {
		t.Fatal("unverified persisted hint was accepted")
	}
}
