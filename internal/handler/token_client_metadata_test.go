package handler

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"go.gh.ink/toolbox/data"
)

// metadataTokenResponse 验证令牌响应状态，无需记录来自意外成功回复的凭据
func metadataTokenResponse(t *testing.T, fixture *metadataFixture, request *http.Request, want int) []byte {
	t.Helper()
	response, err := fixture.app.Test(request)

	if err != nil {
		t.Fatal(err)
	}

	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)

	if err != nil {
		t.Fatal(err)
	}

	if response.StatusCode != want {
		t.Fatal("unexpected token status", response.StatusCode, "expected", want)
	}

	return body
}

// metadataGrantValues 准备一个未使用的动态授权代码或刷新凭据
func metadataGrantValues(t *testing.T, fixture *metadataFixture, grant string) url.Values {
	t.Helper()
	code := fixture.approve(t, fixture.begin(t, fixture.parameters(t)))

	if grant == "refresh_token" {
		tokens := fixture.exchange(t, code)
		return url.Values{"client_id": {fixture.id}, "grant_type": {grant}, "refresh_token": {tokens["refresh_token"].(string)}}
	}

	return url.Values{"client_id": {fixture.id}, "grant_type": {grant}, "code": {code}, "redirect_uri": {fixture.redirect}, "code_verifier": {fixture.verifier}}
}

// alternativeMetadataClient 仅将客户端标识符移动到选定的不支持的传输源中
func alternativeMetadataClient(t *testing.T, fixture *metadataFixture, values url.Values, source string) *http.Request {
	t.Helper()
	moved, err := url.ParseQuery(values.Encode())

	if err != nil {
		t.Fatal(err)
	}

	moved.Del("client_id")
	request := fixture.form(t, moved)

	if source == "query" {
		request.URL.RawQuery = url.Values{"client_id": {fixture.id}}.Encode()
	} else {
		request.SetBasicAuth(url.QueryEscape(fixture.id), "fixture-secret")
	}

	return request
}

// TestDynamicTokenClientSources 在消耗凭据之前拒绝其他传输方式，并收取其共享配额
func TestDynamicTokenClientSources(t *testing.T) {
	base := newBoundaryFixture(t)
	enableMetadataTest(t, true)
	defer enableMetadataTest(t, false)

	for _, grant := range []string{"authorization_code", "refresh_token"} {
		for _, source := range []string{"query", "encoded_basic"} {
			t.Run(data.StrConcat(grant, "/", source), func(t *testing.T) {
				fixture := newMetadataFixture(t, base.app, &base.key.PublicKey, source)
				values := metadataGrantValues(t, fixture, grant)
				key := testutil.Must(cache.Key("limit:cimd-protocol-ip", "0.0.0.0"))
				before, err := cache.R.Get(context.Background(), key).Int64()

				if err != nil {
					t.Fatal(err)
				}

				metadataTestExec(t, "UPDATE oidc_client_metadata SET expires_at=now()-interval '1 minute' WHERE client_id=?", fixture.id)
				body := metadataTokenResponse(t, fixture, alternativeMetadataClient(t, fixture, values, source), 401)

				if fixture.decode(t, body)["error"] != "invalid_client" {
					t.Fatal("unexpected dynamic authentication failure")
				}

				after, err := cache.R.Get(context.Background(), key).Int64()
				if err != nil || after != before+1 {
					t.Fatal("alternative identifier bypassed the metadata quota", before, after, err)
				}

				// 被拒绝的传输必须保留其原始凭据，以便用于支持的形式
				metadataTestExec(t, "UPDATE oidc_client_metadata SET expires_at=now()+interval '1 hour' WHERE client_id=?", fixture.id)
				body = metadataTokenResponse(t, fixture, fixture.form(t, values), 200)

				if fixture.decode(t, body)["access_token"] == nil {
					t.Fatal("rejected transport consumed the original grant")
				}
			})
		}
	}
}

// TestDynamicTokenExpiredSnapshotRevalidates 当注册表无法执行新的检索时，拒绝旧的元数据
func TestDynamicTokenExpiredSnapshotRevalidates(t *testing.T) {
	base := newBoundaryFixture(t)
	enableMetadataTest(t, true)
	defer enableMetadataTest(t, false)
	fixture := newMetadataFixture(t, base.app, &base.key.PublicKey, "expired metadata")
	values := metadataGrantValues(t, fixture, "refresh_token")
	metadataTestExec(t, "UPDATE oidc_client_metadata SET expires_at=now()-interval '1 minute' WHERE client_id=?", fixture.id)
	key := testutil.Must(cache.Key("limit:cimd-fetch-url", fixture.id))

	if err := cache.R.Set(context.Background(), key, 1, time.Minute).Err(); err != nil {
		t.Fatal(err)
	}

	body := metadataTokenResponse(t, fixture, fixture.form(t, values), 503)

	if fixture.decode(t, body)["error"] != "temporarily_unavailable" {
		t.Fatal("stale metadata did not return a retryable verification failure")
	}

	count, err := cache.R.Get(context.Background(), key).Int64()

	if err != nil || count != 2 {
		t.Fatal("expired metadata did not reach the registry retrieval gate", count, err)
	}

	metadataTestExec(t, "UPDATE oidc_client_metadata SET expires_at=now()+interval '1 hour' WHERE client_id=?", fixture.id)
	body = metadataTokenResponse(t, fixture, fixture.form(t, values), 200)

	if fixture.decode(t, body)["access_token"] == nil {
		t.Fatal("metadata failure consumed refresh authority")
	}
}

// TestDynamicRefreshQuotaPreservesGrant 验证浏览器重试指导以及未消耗的刷新凭据
func TestDynamicRefreshQuotaPreservesGrant(t *testing.T) {
	base := newBoundaryFixture(t)
	enableMetadataTest(t, true)
	defer enableMetadataTest(t, false)
	fixture := newMetadataFixture(t, base.app, &base.key.PublicKey, "refresh quota")
	values := metadataGrantValues(t, fixture, "refresh_token")
	key := testutil.Must(cache.Key("limit:cimd-protocol-ip", "0.0.0.0"))
	ctx := context.Background()
	if err := cache.R.Set(ctx, key, 30, time.Minute).Err(); err != nil {
		t.Fatal(err)
	}

	request := fixture.form(t, values)
	request.Header.Set("Origin", "https://app.example.test")
	response, err := fixture.app.Test(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != 429 || fixture.decode(t, body)["error"] != "temporarily_unavailable" {
		t.Fatal("missing temporary quota response", response.StatusCode, err)
	}
	if response.Header.Get("Retry-After") != "60" || response.Header.Get("Access-Control-Allow-Origin") != "*" ||
		response.Header.Get("Access-Control-Expose-Headers") != "Retry-After" {
		t.Fatal("retry delay unavailable to the browser")
	}

	if err := cache.R.Del(ctx, key).Err(); err != nil {
		t.Fatal(err)
	}
	if fixture.decode(t, metadataTokenResponse(t, fixture, fixture.form(t, values), 200))["access_token"] == nil {
		t.Fatal("quota consumed the refresh credential")
	}
}

// TestTokenQueriesAreRejectedAcrossGrants 将静态且专用的令牌输入排除在 URL 查询之外
func TestTokenQueriesAreRejectedAcrossGrants(t *testing.T) {
	fixture := newBoundaryFixture(t)

	for _, grant := range []string{
		"authorization_code",
		"refresh_token",
		"urn:ietf:params:oauth:grant-type:device_code",
		"urn:ietf:params:oauth:grant-type:token-exchange",
	} {
		t.Run(grant, func(t *testing.T) {
			values := url.Values{"client_id": {fixture.client.ID}, "grant_type": {grant}}
			request := (&metadataFixture{}).form(t, values)
			request.URL.RawQuery = "extra=value"
			body := metadataTokenResponse(t, &metadataFixture{app: fixture.app}, request, 400)

			if (&metadataFixture{}).decode(t, body)["error"] != "invalid_request" {
				t.Fatal("token query reached grant processing")
			}
		})
	}
}

// TestStaticTokenQueryPreservesGrant 在消耗有效的静态应用权限之前，拒绝 URL 参数
func TestStaticTokenQueryPreservesGrant(t *testing.T) {
	fixture := newBoundaryFixture(t)
	for _, kind := range []string{"authorization_code", "refresh_token"} {
		t.Run(kind, func(t *testing.T) {
			grant := newBoundaryGrantFixture(fixture)
			code := grant.authorise(t)
			values := url.Values{
				"client_id": {fixture.client.ID}, "grant_type": {"authorization_code"}, "code": {code},
				"redirect_uri": {fixture.client.Redirects[0]}, "code_verifier": {grant.verifier},
			}
			if kind == "refresh_token" {
				status, tokens := grant.exchange(t, values)
				if status != 200 {
					t.Fatal("static grant preparation failed", status)
				}
				values = url.Values{"client_id": {fixture.client.ID}, "grant_type": {kind}, "refresh_token": {tokens["refresh_token"].(string)}}
			}

			// 在代码消耗或轮换刷新之前拒绝查询
			transport := &metadataFixture{app: fixture.app}
			request := transport.form(t, values)
			request.URL.RawQuery = "extra=value"
			body := metadataTokenResponse(t, transport, request, 400)
			if transport.decode(t, body)["error"] != "invalid_request" {
				t.Fatal("static query rejection changed category")
			}
			body = metadataTokenResponse(t, transport, transport.form(t, values), 200)
			if transport.decode(t, body)["access_token"] == nil {
				t.Fatal("query rejection consumed valid static authority")
			}
		})
	}
}
