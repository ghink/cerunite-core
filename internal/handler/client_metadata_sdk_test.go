package handler

import (
	"bufio"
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
	"git.ghink.net/ghink/cerunite-core/internal/testutil/testenv"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// metadataBridge 该服务为在签发方主机下运行的独立应用提供服务，由 SDK 的测试传输层进行调用
func metadataBridge(t *testing.T, app *fiber.App) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.URL.Scheme = "http"
		r.URL.Host = "localhost:8080"
		r.Host = "localhost:8080"
		res, err := app.Test(r, fiber.TestConfig{Timeout: 15 * time.Second})

		if err != nil {
			http.Error(w, "test bridge failed", http.StatusServiceUnavailable)
			return
		}

		defer res.Body.Close()

		for k, vs := range res.Header {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}

		w.WriteHeader(res.StatusCode)
		_, _ = io.Copy(w, res.Body)
	}))
	t.Cleanup(server.Close)
	return server
}

// metadataCommand 为某个 URL 客户端标识符准备 Go 或 TypeScript 探针
func metadataCommand(ctx context.Context, t *testing.T, app *fiber.App, client *model.Client, typescript bool) *exec.Cmd {
	t.Helper()
	executable := testenv.Probe(t, typescript, "CIMD SDK conformance")
	command := exec.CommandContext(ctx, executable)

	if typescript {
		script, err := filepath.Abs("../../../cerunite-sdk-ts/test/metadata-issuer-probe.mjs")

		if err != nil {
			t.Fatal(err)
		}

		command = exec.CommandContext(ctx, executable, script)
	}

	command.Env = append(
		os.Environ(), "CERUNITE_PROBE_MODE=metadata", data.StrConcat("CERUNITE_PROBE_REDIRECT=", client.Redirects[0]),
		data.StrConcat("CERUNITE_PROBE_DIAL=", metadataBridge(t, app).Listener.Addr().String()), data.StrConcat("CERUNITE_PROBE_CLIENT=", client.ID),
	)
	return command
}

// metadataOutcome 报告 SDK 在用户登录、刷新和撤销后的观察结果
type metadataOutcome struct {
	// Subject 标识 SDK 登录的账号
	Subject string `json:"subject"`
	// Refreshed 报告称刷新操作已轮换了令牌
	Refreshed bool `json:"refreshed"`
	// Revoked 报告称，被撤销的令牌随后被拒绝了
	Revoked bool `json:"revoked"`
}

// testMetadataSDK 使用 URL 标识符对已注册的应用运行真实 SDK
func testMetadataSDK(t *testing.T, app *fiber.App, user *model.User, client *model.Client, typescript bool, approve func(string) string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	command := metadataCommand(ctx, t, app, client, typescript)
	stdout, err := command.StdoutPipe()

	if err != nil {
		t.Fatal(err)
	}

	stdin, err := command.StdinPipe()

	if err != nil {
		t.Fatal(err)
	}

	if err = command.Start(); err != nil {
		t.Fatal("CIMD SDK probe could not start")
	}

	defer func() { _ = command.Process.Kill(); _ = command.Wait() }()
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 1024), 16384)

	// 在浏览器测试数据中验证 SDK 传递的地址，并将回调返回给 SDK
	var handoff struct {
		URL string `json:"authorisation_url"`
	}

	if !scanner.Scan() || json.Unmarshal(scanner.Bytes(), &handoff) != nil || handoff.URL == "" {
		t.Fatal("SDK authorisation handoff missing or invalid")
	}

	if err = json.NewEncoder(stdin).Encode(map[string]string{"callback": approve(handoff.URL)}); err != nil {
		t.Fatal(err)
	}

	_ = stdin.Close()
	var result metadataOutcome

	if !scanner.Scan() || json.Unmarshal(scanner.Bytes(), &result) != nil {
		t.Fatal("CIMD SDK completion missing")
	}

	if result.Subject != user.UID || !result.Refreshed || !result.Revoked {
		t.Fatal("SDK CIMD identity or lifecycle mismatch")
	}

	if err = command.Wait(); err != nil {
		t.Fatal("CIMD SDK probe failed")
	}

	requireMetadataTokensRevoked(t, user, client)
}

// requireMetadataTokensRevoked 确认存储在系统中的信息表明，签发方已对提供给该 SDK 的令牌进行了轮换和撤销操作
func requireMetadataTokensRevoked(t *testing.T, user *model.User, client *model.Client) {
	t.Helper()
	var total, active int
	const query = "SELECT count(*),count(*) FILTER (WHERE NOT revoked) FROM oidc_tokens WHERE subject=$1 AND client_id=$2"

	if err := database.E.DB().QueryRow(query, user.UID, client.ID).Scan(&total, &active); err != nil || total != 2 || active != 0 {
		t.Fatal("SDK did not rotate and revoke actual issuer dynamic tokens", err)
	}
}
