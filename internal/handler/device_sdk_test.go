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
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/testutil/testenv"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// testDeviceSDK 对隔离的签发方运行现有的设备 SDK
func testDeviceSDK(t *testing.T, app *fiber.App, user *model.User, client *model.Client, approve func(string)) {
	t.Helper()
	probe := testenv.Probe(t, false, "device SDK conformance")

	// 通过已注册的本机应用程序发送 SDK 的 HTTP 调用
	bridge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	defer bridge.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, probe)
	command.Env = append(
		os.Environ(),
		"CERUNITE_PROBE_MODE=device",
		data.StrConcat("CERUNITE_PROBE_DIAL=", bridge.Listener.Addr().String()),
		data.StrConcat("CERUNITE_PROBE_CLIENT=", client.ID),
	)
	stdout, err := command.StdoutPipe()

	if err != nil {
		t.Fatal(err)
	}
	stdin, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = command.Start(); err != nil {
		t.Fatal("device SDK probe could not start")
	}
	defer func() { _ = command.Process.Kill(); _ = command.Wait() }()
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 1024), 4096)

	if !scanner.Scan() {
		t.Fatal("SDK verification handoff missing")
	}
	var handoff struct {
		Code string `json:"user_code"`
	}
	if json.Unmarshal(scanner.Bytes(), &handoff) != nil || len(handoff.Code) != 9 {
		t.Fatal("invalid SDK verification handoff")
	}
	approve(handoff.Code)
	if err = json.NewEncoder(stdin).Encode(map[string]bool{"continue": true}); err != nil {
		t.Fatal(err)
	}
	_ = stdin.Close()

	if !scanner.Scan() {
		t.Fatal("device SDK completion missing")
	}
	var result struct {
		Subject   string `json:"subject"`
		Refreshed bool   `json:"refreshed"`
		Revoked   bool   `json:"revoked"`
	}
	if json.Unmarshal(scanner.Bytes(), &result) != nil || result.Subject != user.UID || !result.Refreshed || !result.Revoked {
		t.Fatal("SDK device identity or lifecycle mismatch")
	}
	if err = command.Wait(); err != nil {
		t.Fatal("device SDK probe failed")
	}
	var total, active int
	if err = database.E.DB().QueryRow("SELECT count(*),count(*) FILTER (WHERE NOT revoked) FROM oidc_tokens WHERE subject=$1 AND client_id=$2",
		user.UID, client.ID).Scan(&total, &active); err != nil || total != 2 || active != 0 {
		t.Fatal("SDK did not rotate and revoke actual issuer device tokens", err)
	}
}
