package handler

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"github.com/pquerna/otp/totp"
)

// boundaryAdminFixture 保留管理员操作者以及受众的凭据
type boundaryAdminFixture struct {
	parent                  *boundaryFixture
	adminUser               *model.User
	accountRaw, accountCSRF string
	accountSession          *model.Session
	originalCookies         map[string]*http.Cookie
	code, adminCSRF         string
	elevatedCookie          *http.Cookie
}

// verifyElevation 验证角色、多因素认证、受众以及会话生命周期限制
func (fixture *boundaryFixture) verifyElevation(t *testing.T) {
	t.Helper()

	if status, _ := fixture.api(t, "POST", "/admin-auth/totp", map[string]string{"code": "000000"}, fixture.accountOrigin, fixture.csrf); status != 403 {
		t.Fatal("ordinary user could elevate")
	}

	originalCookies := fixture.cookies
	defer func() { fixture.cookies = originalCookies }()
	admin := newBoundaryAdminFixture(t, fixture, originalCookies)
	admin.verifyElevation(t)
	admin.verifyLogout(t)
	admin.verifyExpiry(t)
	admin.verifyCaseAndAccountLogout(t)
}

// newBoundaryAdminFixture 在提升权限之前创建管理员账号
func newBoundaryAdminFixture(t *testing.T, parent *boundaryFixture, originalCookies map[string]*http.Cookie) *boundaryAdminFixture {
	t.Helper()
	sealed, err := security.Seal("JBSWY3DPEHPK3PXP")

	if err != nil {
		t.Fatal(err)
	}

	adminEmail := "admin@example.test"
	adminUser := &model.User{Email: &adminEmail, ID: security.UUID(), UID: security.UID(), DisplayName: "Admin", Admin: true, TOTPSecret: sealed}

	if _, err := database.E.Insert(adminUser); err != nil {
		t.Fatal(err)
	}

	accountRaw, accountCSRF := security.Token(), security.Token()
	accountSession := &model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPassword},
		ID:        security.Token(),
		UserID:    adminUser.ID,
		TokenHash: security.Digest(accountRaw),
		CSRF:      accountCSRF,
		Audience:  "account",
		AuthTime:  time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	}

	if _, err := database.E.Insert(accountSession); err != nil {
		t.Fatal(err)
	}

	parent.cookies = map[string]*http.Cookie{"cerunite-account": {Name: "cerunite-account", Value: accountRaw}}
	return &boundaryAdminFixture{
		parent:          parent,
		adminUser:       adminUser,
		accountRaw:      accountRaw,
		accountCSRF:     accountCSRF,
		accountSession:  accountSession,
		originalCookies: originalCookies,
	}
}

// verifyElevation 验证提升权限需要最近的多因素认证和账号 CSRF 验证
func (fixture *boundaryAdminFixture) verifyElevation(t *testing.T) {
	t.Helper()

	if status, _ := fixture.parent.api(t, "GET", "/admin/stats", nil, fixture.parent.accountOrigin, ""); status != 401 {
		t.Fatal("role alone granted management access")
	}

	if status, _ := fixture.parent.api(t, "POST", "/admin-auth/totp", map[string]string{"code": "000000"}, fixture.parent.accountOrigin, ""); status != 403 {
		t.Fatal("elevation accepted without account CSRF")
	}

	fixture.parent.api(t, "GET", "/auth/session", nil, fixture.parent.accountOrigin, "") // 建立浏览器绑定

	if status, _ := fixture.parent.api(t, "POST", "/admin-auth/elevate", map[string]any{}, fixture.parent.accountOrigin, fixture.accountCSRF); status != 403 {
		t.Fatal("password-only session reused as MFA")
	}

	// 一个有效的新鲜验证因素可以授予高级受众权限，但不可重放
	code, err := totp.GenerateCode("JBSWY3DPEHPK3PXP", time.Now())

	if err != nil {
		t.Fatal(err)
	}

	status, elevated := fixture.parent.api(t, "POST", "/admin-auth/totp", map[string]string{"code": code}, fixture.parent.accountOrigin, fixture.accountCSRF)

	if status != 200 {
		t.Fatalf("elevation failed: %v", elevated)
	}

	adminCSRF := elevated["data"].(map[string]any)["csrf_token"].(string)

	if status, _ := fixture.parent.api(t, "GET", "/admin/stats", nil, fixture.parent.accountOrigin, ""); status != 200 {
		t.Fatal("elevated access denied")
	}

	if status, _ := fixture.parent.api(
		t,
		"POST",
		"/admin-auth/totp",
		map[string]string{"code": code},
		fixture.parent.accountOrigin,
		fixture.accountCSRF,
	); status != 400 {
		t.Fatal("TOTP replay accepted")
	}

	if status, _ := fixture.parent.api(t, "POST", "/admin-auth/logout", map[string]any{}, fixture.parent.accountOrigin, fixture.accountCSRF); status != 403 {
		t.Fatal("account CSRF accepted for admin write")
	}

	fixture.code, fixture.adminCSRF = code, adminCSRF
}

// verifyLogout 验证提升的 cookie 始终与其源账号绑定，并能够独立撤销
func (fixture *boundaryAdminFixture) verifyLogout(t *testing.T) {
	t.Helper()
	fixture.elevatedCookie = fixture.parent.cookies["cerunite-admin"]
	fixture.parent.cookies["cerunite-account"] = fixture.originalCookies["cerunite-account"]

	if status, _ := fixture.parent.api(t, "GET", "/admin/stats", nil, fixture.parent.accountOrigin, ""); status != 401 {
		t.Fatal("different account could reuse elevated cookie")
	}

	fixture.parent.cookies["cerunite-account"] = &http.Cookie{Name: "cerunite-account", Value: fixture.accountRaw}

	if status, _ := fixture.parent.api(t, "POST", "/admin-auth/logout", map[string]any{}, fixture.parent.accountOrigin, fixture.adminCSRF); status != 200 {
		t.Fatal("management logout failed")
	}

	if status, _ := fixture.parent.api(t, "GET", "/auth/session", nil, fixture.parent.accountOrigin, ""); status != 200 {
		t.Fatal("management logout ended personal session")
	}

	if status, _ := fixture.parent.api(t, "GET", "/admin/stats", nil, fixture.parent.accountOrigin, ""); status != 401 {
		t.Fatal("management logout retained access")
	}

	fixture.parent.cookies["cerunite-admin"] = fixture.elevatedCookie

	if status, _ := fixture.parent.api(t, "GET", "/admin/stats", nil, fixture.parent.accountOrigin, ""); status != 401 {
		t.Fatal("revoked admin cookie replay accepted")
	}
}

// verifyExpiry 检查已过期的提升权限，保留普通账号会话
func (fixture *boundaryAdminFixture) verifyExpiry(t *testing.T) {
	t.Helper()
	// 一个过期的提升会话仍然可以使用普通账号
	expiredRaw := security.Token()
	expired := &model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, Second: model.FactorTOTP},
		ID:        security.Token(),
		UserID:    fixture.adminUser.ID,
		TokenHash: security.Digest(expiredRaw),
		CSRF:      security.Token(),
		Audience:  "admin",
		MFA:       true,
		AuthTime:  time.Now(),
		ExpiresAt: time.Now().Add(-time.Minute),
	}

	if _, err := database.E.Insert(expired); err != nil {
		t.Fatal(err)
	}

	fixture.parent.cookies["cerunite-admin"] = &http.Cookie{Name: "cerunite-admin", Value: expiredRaw}

	if status, _ := fixture.parent.api(t, "GET", "/admin/stats", nil, fixture.parent.accountOrigin, ""); status != 401 {
		t.Fatal("expired elevation accepted")
	}

	if status, _ := fixture.parent.api(t, "GET", "/auth/session", nil, fixture.parent.accountOrigin, ""); status != 200 {
		t.Fatal("expired elevation affected personal session")
	}

	if _, err := database.E.Table(new(model.Session)).Where("id = ?", fixture.accountSession.ID).Update(
		map[string]any{"authentication": `{"version":1,"primary":"password","second":"totp"}`, "mfa": true, "auth_time": time.Now()},
	); err != nil {
		t.Fatal(err)
	}
}

// verifyCaseAndAccountLogout 检查路由情况，且注销后无法保留高级权限
func (fixture *boundaryAdminFixture) verifyCaseAndAccountLogout(t *testing.T) {
	t.Helper()
	// 混合大小写路径不得到达账号受众下的提升级别
	before := new(model.Session)

	if _, err := database.E.ID(fixture.accountSession.ID).Get(before); err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{"/API/V1/ADMIN-AUTH/elevate", "/api/v1/Admin-Auth/elevate"} {
		res, _ := fixture.parent.request(t, "POST", path, strings.NewReader("{}"), fixture.parent.accountOrigin, fixture.accountCSRF, "application/json", "", true)

		if res.StatusCode != 404 {
			t.Fatalf("mixed-case elevation path %s returned %d", path, res.StatusCode)
		}
	}

	after := new(model.Session)

	if _, err := database.E.ID(fixture.accountSession.ID).Get(after); err != nil {
		t.Fatal(err)
	}

	if after.TokenHash != before.TokenHash || !after.AuthTime.Equal(before.AuthTime) || !after.ExpiresAt.Equal(before.ExpiresAt) {
		t.Fatal("mixed-case elevation path reissued the account session")
	}

	if status, _ := fixture.parent.api(t, "POST", "/admin-auth/elevate", map[string]any{}, fixture.parent.accountOrigin, fixture.accountCSRF); status != 200 {
		t.Fatal("recent verified MFA could not elevate")
	}

	if status, _ := fixture.parent.api(t, "GET", "/admin/stats", nil, fixture.parent.accountOrigin, ""); status != 200 {
		t.Fatal("reused MFA did not establish management session")
	}

	if status, _ := fixture.parent.api(t, "POST", "/auth/logout", map[string]any{}, fixture.parent.accountOrigin, fixture.accountCSRF); status != 200 {
		t.Fatal("account logout failed")
	}

	count, err := database.E.Where("user_id = ? AND audience = ? AND expires_at > CURRENT_TIMESTAMP", fixture.adminUser.ID, "admin").Count(new(model.Session))

	if err != nil || count != 0 {
		t.Fatal("account logout left live management session")
	}

	if status, _ := fixture.parent.api(
		t,
		"POST",
		"/admin-auth/totp",
		map[string]string{"code": fixture.code},
		fixture.parent.accountOrigin,
		fixture.accountCSRF,
	); status != 401 {
		t.Fatal("revoked account could elevate")
	}
}
