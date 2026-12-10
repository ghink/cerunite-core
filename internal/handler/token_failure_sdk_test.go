package handler

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/testutil/testenv"

	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// tokenFailureBridge 在将签発方暴露给 SDK 子进程的同时，保留已配置的签発方信息
func tokenFailureBridge(t *testing.T, app *fiber.App) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.URL.Scheme, r.URL.Host, r.Host = "http", "localhost:8080", "localhost:8080"
		response, err := app.Test(r, fiber.TestConfig{Timeout: 15 * time.Second})
		if err != nil {
			http.Error(w, apperrors.ErrServiceUnavailable.Error(), http.StatusServiceUnavailable)
			return
		}
		defer response.Body.Close()
		for key, values := range response.Header {
			for _, value := range values {
				w.Header().Add(key, value)
			}
		}
		w.WriteHeader(response.StatusCode)
		_, _ = io.Copy(w, response.Body)
	}))
	t.Cleanup(server.Close)
	return server
}

// tokenFailureCommand 为公开 SDK 准备独立进程，环境变量中不写入凭据
func tokenFailureCommand(t *testing.T, fixture *metadataFixture, language string) *exec.Cmd {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	executable := testenv.Probe(t, language == "TypeScript", "token failure conformance")
	command := exec.CommandContext(ctx, executable)
	if language == "TypeScript" {
		script, err := filepath.Abs("../../../cerunite-sdk-ts/test/token-failure-issuer-probe.mjs")
		if err != nil {
			t.Fatal(err)
		}
		command = exec.CommandContext(ctx, executable, script)
	}

	bridge := tokenFailureBridge(t, fixture.app)
	command.Env = append(os.Environ(), "CERUNITE_PROBE_MODE=token-failures", data.StrConcat("CERUNITE_PROBE_REDIRECT=", fixture.redirect),
		data.StrConcat("CERUNITE_PROBE_DIAL=", bridge.Listener.Addr().String()), data.StrConcat("CERUNITE_PROBE_CLIENT=", fixture.id))
	return command
}

// tokenFailureHandoff 在更改实时令牌和身份验证策略之前，先完成授权同意
func tokenFailureHandoff(t *testing.T, fixture *metadataFixture, output *json.Decoder, input *json.Encoder) {
	t.Helper()
	var message struct {
		URL   string `json:"authorisation_url"`
		Ready bool   `json:"ready"`
	}
	if err := output.Decode(&message); err != nil || message.URL == "" {
		t.Fatal("token failure SDK authorisation handoff missing")
	}
	parsed, err := url.Parse(message.URL)
	if err != nil {
		t.Fatal("token failure SDK authorisation URL invalid")
	}
	fixture.approve(t, fixture.begin(t, parsed.Query()))
	if err := input.Encode(map[string]string{"callback": fixture.lastCallback}); err != nil {
		t.Fatal("token failure SDK callback could not be delivered")
	}

	if err := output.Decode(&message); err != nil || !message.Ready {
		t.Fatal("token failure SDK did not verify its initial login")
	}
	metadataTestExec(t, "UPDATE oidc_tokens SET revoked=true WHERE client_id=?", fixture.id)
	metadataTestExec(t, "UPDATE oidc_clients SET require_mfa=true WHERE id=?", fixture.id)
	if err := input.Encode(map[string]bool{"ready": true}); err != nil {
		t.Fatal("token failure SDK policy change could not be acknowledged")
	}
}

// runTokenFailureSDK 通过 SDK 验证终端恢复功能，以应对真实的系统错误响应
func runTokenFailureSDK(t *testing.T, fixture *metadataFixture, language string) {
	t.Helper()
	command := tokenFailureCommand(t, fixture, language)
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal("token failure SDK could not start")
	}
	defer func() { _ = command.Process.Kill(); _ = command.Wait() }()
	output := json.NewDecoder(io.LimitReader(stdout, 32768))
	tokenFailureHandoff(t, fixture, output, json.NewEncoder(stdin))
	_ = stdin.Close()

	var result struct{ Success bool }
	if err := output.Decode(&result); err != nil || !result.Success {
		t.Fatal("token failure SDK did not preserve terminal recovery semantics")
	}
	if err := command.Wait(); err != nil {
		t.Fatal("token failure SDK failed")
	}
	var total, consumed int
	query := "SELECT count(*),count(*) FILTER(WHERE used) FROM oidc_refresh WHERE client_id=$1"
	if err := database.E.DB().DB.QueryRow(query, fixture.id).Scan(&total, &consumed); err != nil || total != 1 || consumed != 0 {
		t.Fatal("terminal SDK refresh unexpectedly rotated its credential", err)
	}
}

// TestTokenFailureSDKConformance 验证公共 SDK 在实际的承载者和刷新失败边界下是否满足条件
func TestTokenFailureSDKConformance(t *testing.T) {
	base := newBoundaryFixture(t)
	enableMetadataTest(t, true)
	defer enableMetadataTest(t, false)
	for _, language := range []string{"Go", "TypeScript"} {
		t.Run(language, func(t *testing.T) {
			fixture := newMetadataFixture(t, base.app, &base.key.PublicKey, "token failures")
			runTokenFailureSDK(t, fixture, language)
		})
	}
}
