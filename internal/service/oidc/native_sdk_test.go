package oidc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"

	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// nativeBridge 该代码用于验证在生产签发方主机下运行的隔离应用，由 SDK 的测试传输层进行调用
func nativeBridge(t *testing.T, app *fiber.App) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.URL.Scheme = "http"
		r.URL.Host = "localhost:8080"
		r.Host = "localhost:8080"
		res, err := app.Test(r, fiber.TestConfig{Timeout: 15 * time.Second})

		if err != nil {
			http.Error(w, "test bridge unavailable", http.StatusServiceUnavailable)
			return
		}

		defer res.Body.Close()

		for key, values := range res.Header {
			for _, v := range values {
				w.Header().Add(key, v)
			}
		}

		w.WriteHeader(res.StatusCode)
		_, _ = io.Copy(w, res.Body)
	}))
	t.Cleanup(server.Close)
	return server
}

// nativeCommand 准备 Go 探针、Go 业务后端探针或独立的 TypeScript 探针
func nativeCommand(
	ctx context.Context, t *testing.T, app *fiber.App, kind, executable string, client model.Client, connection *identity.Connection,
) *exec.Cmd {
	t.Helper()
	command := exec.CommandContext(ctx, executable)

	if kind == "typescript standalone" {
		script, err := filepath.Abs("../../../../cerunite-sdk-ts/test/native-issuer-probe.mjs")

		if err != nil {
			t.Fatal(err)
		}

		command = exec.CommandContext(ctx, executable, script)
	}

	mode := "native"

	if kind == "go business backend" {
		mode = "mini-bff"
	}

	command.Env = append(
		os.Environ(), data.StrConcat("CERUNITE_PROBE_MODE=", mode), data.StrConcat("CERUNITE_PROBE_DIAL=", nativeBridge(t, app).Listener.Addr().String()),
		data.StrConcat(
			"CERUNITE_PROBE_CLIENT=",
			client.ID,
		), data.StrConcat("CERUNITE_PROBE_CONNECTION=", connection.ID), data.StrConcat("CERUNITE_PROBE_REDIRECT=", client.Redirects[0]),
	)
	return command
}

// nativeOutcome 报告 SDK 在原生登录、刷新和撤销后所观察到的内容
type nativeOutcome struct {
	// Subject 标识 SDK 登录的账号
	Subject string `json:"subject"`
	// Verified 报告称已验证签署的声明
	Verified bool `json:"verified_claims"`
	// Refreshed 报告称刷新操作已轮换了令牌
	Refreshed bool `json:"refreshed"`
	// Revoked 报告称，被撤销的令牌随后被拒绝了
	Revoked bool `json:"revoked"`
}

// testNativeSDK 运行针对真实提供方的 SDK，使用原生事务存储、存储和密钥，仅以平台代码交换作为测试数据
func testNativeSDK(t *testing.T, app *fiber.App, kind, executable string, user model.User, client model.Client, connection *identity.Connection) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	command := nativeCommand(ctx, t, app, kind, executable, client, connection)
	var diagnostic bytes.Buffer
	command.Stderr = &diagnostic
	stdout, err := command.StdoutPipe()

	if err != nil {
		t.Fatal(err)
	}

	stdin, err := command.StdinPipe()

	if err != nil {
		t.Fatal(err)
	}

	if err = command.Start(); err != nil {
		t.Fatal("native SDK probe could not start")
	}

	defer func() { _ = command.Process.Kill(); _ = command.Wait() }()
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 1024), 8192)

	// 使用测试账号收到的验证码完成 SDK 提示的待办操作
	var handoff struct {
		Status string `json:"status"`
	}

	if !scanner.Scan() || json.Unmarshal(scanner.Bytes(), &handoff) != nil || handoff.Status != "pending" {
		t.Fatal("native SDK handoff missing or invalid")
	}

	if err = json.NewEncoder(stdin).Encode(map[string]string{"identifier": *user.Email, "code": "123456"}); err != nil {
		t.Fatal("native fixture handoff failed")
	}

	_ = stdin.Close()

	if !scanner.Scan() {
		_ = command.Wait()
		t.Fatalf("native SDK completion missing: %s", diagnostic.String())
	}

	var result nativeOutcome

	if json.Unmarshal(scanner.Bytes(), &result) != nil || result.Subject != user.UID || !result.Verified || !result.Revoked {
		t.Fatal("native SDK identity or lifecycle mismatch")
	}

	// 业务后端在未经刷新的情况下结束会话
	if kind != "go business backend" && !result.Refreshed {
		t.Fatal("native SDK did not refresh its tokens")
	}

	if err = command.Wait(); err != nil {
		t.Fatal("native SDK probe failed")
	}

	requireNativeOutcomeStored(t, user, connection)
}

// requireNativeOutcomeStored 确认存储在系统中的信息表明，该 SDK 已撤销其令牌，且该身份仍然保持关联状态
func requireNativeOutcomeStored(t *testing.T, user model.User, connection *identity.Connection) {
	t.Helper()
	var total, active int
	const tokens = "SELECT count(*),count(*) FILTER (WHERE NOT revoked) FROM oidc_tokens WHERE subject=$1"

	if err := database.E.DB().DB.QueryRow(tokens, user.UID).Scan(&total, &active); err != nil || total < 2 || active != 0 {
		t.Fatal("SDK did not revoke actual issuer tokens", err)
	}

	var linked bool
	const identities = "SELECT EXISTS(SELECT 1 FROM mini_identities WHERE user_id=$1 AND app_id=$2)"

	if err := database.E.DB().DB.QueryRow(identities, user.ID, connection.AppID).Scan(&linked); err != nil || !linked {
		t.Fatal("SDK native flow did not persist identity", err)
	}
}
