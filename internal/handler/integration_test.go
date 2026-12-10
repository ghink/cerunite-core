package handler

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// TestOIDCAndAPIBoundaries 同时调用实际提供方和 API 中间件
func TestOIDCAndAPIBoundaries(t *testing.T) {
	fixture := newBoundaryFixture(t)

	// 在每次选择场景之前，重置共享传输层的请求配额
	run := func(name string, scenario func(*testing.T)) {
		t.Run(name, func(t *testing.T) {
			resetIssuerQuota(t)
			scenario(t)
		})
	}
	run("browser API boundaries", fixture.verifyBrowserBoundaries)
	run("unified administrator elevation boundaries", fixture.verifyElevation)
	run("removed protocol routes", fixture.verifyRemovedRoutes)
	run("browser API SDK", func(t *testing.T) { testBrowserSDK(t, fixture.app) })
	run("administrator user lifecycle", func(t *testing.T) { testAdminUserManagement(t, fixture.app) })
	run("front-channel logout navigation", func(t *testing.T) { testFrontchannelNavigation(t, fixture.app) })
	run("machine management API", func(t *testing.T) { testManagement(t, fixture.app) })
	run("personal access tokens", func(t *testing.T) { testPersonalTokens(t, fixture.app) })
	run("precise session revocation", func(t *testing.T) { testSessionRevocation(t, fixture.app) })
	run("local session geolocation", func(t *testing.T) { testSessionLocations(t, fixture.app) })
	run("administrator impersonation", func(t *testing.T) { testImpersonation(t, fixture.app) })

	// 保留扩展签发方场景的原始顺序
	run("support ID token deadline through Fiber", func(t *testing.T) { testSupportTokenDeadline(t, fixture.app, &fixture.key.PublicKey) })
	run("device authorisation", func(t *testing.T) { testDeviceAuthorisation(t, fixture.app, &fixture.key.PublicKey) })
	run("client metadata", func(t *testing.T) { testClientMetadata(t, fixture.app, &fixture.key.PublicKey) })
	run("real SDK impersonation conformance", func(t *testing.T) { testSDKImpersonation(t, fixture.app) })
	run("localisation and notification snapshots", func(t *testing.T) { testLocalisation(t, fixture.app) })
	run("credential change continuity", func(t *testing.T) { testCredentialChangeContinuity(t, fixture.app) })
	run("reauthentication factor authority", func(t *testing.T) { testReauthenticationAuthority(t, fixture.app) })
	run("rejected audit bounds", testRejectedAuditLimits)
	run("security audit atomicity", func(t *testing.T) { testAuditAtomicity(t, fixture.app) })
	run("consumer identity policies", func(t *testing.T) { testConsumerIdentity(t, fixture.app) })
	run("connectors and avatar lifecycle", func(t *testing.T) { testConnectorsAndAvatars(t, fixture.app) })

	run("reviewed account deletion", func(t *testing.T) { testAccountDeletion(t, fixture.app) })
	run("protocol outage log ownership", func(t *testing.T) { testProtocolOutageLog(t, fixture.app) })
	run("form post denial delivery", func(t *testing.T) { testFormPostDenial(t, fixture.app, fixture.client) })
	run("shared browser grant", fixture.verifyBrowserGrant)
}

// verifyBrowserGrant 针对一个授权，执行发现、浏览器授权、令牌处理以及注销操作
func (fixture *boundaryFixture) verifyBrowserGrant(t *testing.T) {
	t.Helper()
	fixture.verifyDiscovery(t)
	grant := newBoundaryGrantFixture(fixture)
	t.Run("form post is audited and anonymous callbacks do not create audit records", grant.verifyFormPost)
	grant.issue(t)
	t.Run("identity hint rejects a different browser account", func(t *testing.T) {
		testSubjectHintBoundary(t, fixture.app, fixture.client, grant.idtoken)
	})

	// 通过身份验证、进一步的交换和注销来行使已授权的权限
	grant.verifyIdentity(t)
	grant.verifyReplay(t)
	grant.verifySilentConsent(t)
	grant.verifyConfidential(t)
	grant.verifyTraditional(t)
	grant.verifyLogout(t)
	fixture.verifyEmptyLogout(t)
}

// verifyBrowserBoundaries 验证外部来源、CSRF、受众和公共会话标识符
func (fixture *boundaryFixture) verifyBrowserBoundaries(t *testing.T) {
	t.Helper()

	if status, _ := fixture.api(t, "GET", "/auth/session", nil, "https://evil.example", ""); status != 403 {
		t.Fatal("foreign origin accepted")
	}

	if status, _ := fixture.api(t, "PATCH", "/account/profile", map[string]string{"display_name": "nope"}, fixture.accountOrigin, ""); status != 403 {
		t.Fatal("CSRF-less change accepted")
	}

	if status, _ := fixture.api(t, "GET", "/admin/users", nil, fixture.accountOrigin, ""); status != 401 {
		t.Fatal("account cookie accepted for admin")
	}

	status, session := fixture.api(t, "GET", "/auth/session", nil, fixture.accountOrigin, "")

	if status != 200 || session["code"] != float64(200) {
		t.Fatalf("session envelope invalid: %v", session)
	}

	if strings.Contains(fmt.Sprint(session), fixture.u.ID) {
		t.Fatal("internal UUID leaked")
	}
}

// verifyRemovedRoutes 验证已移除的协议端点是否仍然不可用
func (fixture *boundaryFixture) verifyRemovedRoutes(t *testing.T) {
	t.Helper()

	for _, path := range []string{"/saml/metadata", "/saml/sso", "/saml/logout", "/saml/logout/continue"} {
		response, _ := fixture.request(t, "GET", path, nil, "", "", "", "", false)

		if response.StatusCode != http.StatusNotFound {
			t.Fatalf("retired endpoint %s returned %d", path, response.StatusCode)
		}
	}
}

// verifyDiscovery 检查广告的功能以及支持的界面语言
func (fixture *boundaryFixture) verifyDiscovery(t *testing.T) {
	t.Helper()
	discovery, body := fixture.request(t, "GET", "/.well-known/openid-configuration", nil, "", "", "", "", false)

	if discovery.StatusCode != 200 || !bytes.Contains(body, []byte("authorization_endpoint")) {
		t.Fatalf("discovery failed %s", body)
	}
	keys, _ := fixture.request(t, "GET", "/keys", nil, "", "", "", "", false)
	if keys.StatusCode != 200 || keys.Header.Get("Cache-Control") != "no-store" || discovery.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("issuer metadata lost its uncached response policy")
	}
	for _, published := range []*http.Response{discovery, keys} {
		exposed := strings.ToLower(published.Header.Get("Access-Control-Expose-Headers"))
		if !strings.Contains(exposed, "age") || !strings.Contains(exposed, "date") {
			t.Fatal("issuer metadata omitted browser cache age headers", exposed)
		}
	}

	if bytes.Contains(body, []byte("implicit")) || bytes.Contains(body, []byte("jwt-bearer")) || bytes.Contains(body, []byte("device_authorization_endpoint")) {
		t.Fatalf("discovery advertises unsupported capabilities: %s", body)
	}

	var locales struct {
		Supported []string `json:"ui_locales_supported"`
	}

	if e := json.Unmarshal(body, &locales); e != nil || !slices.Contains(locales.Supported, "en") || !slices.Contains(locales.Supported, "zh-CN") {
		t.Fatal("missing supported UI locales", e, locales)
	}
}

// verifyEmptyLogout 验证一个空的 logout 请求不需要冗余的 JSON 体
func (fixture *boundaryFixture) verifyEmptyLogout(t *testing.T) {
	t.Helper()
	// 一个空的 logout POST 请求不需要一个重复的 JSON 主体
	fixture.basicClient, fixture.basicSecret = "", ""
	res, _ := fixture.request(t, "POST", "/api/v1/auth/logout", nil, fixture.accountOrigin, fixture.csrf, "", "", true)

	if res.StatusCode == 415 {
		t.Fatal("empty logout incorrectly requires Content-Type")
	}
}
