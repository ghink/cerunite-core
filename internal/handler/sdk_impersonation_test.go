package handler

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/testutil/testenv"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// testSDKImpersonation 验证两个 SDK 是否适用于独立的签发方 HTTP 接口
func testSDKImpersonation(t *testing.T, app *fiber.App) {
	if config.Get().URLs.API != "http://localhost:8080" {
		t.Fatal("unexpected disposable fixture issuer")
	}

	server := newSDKImpersonationBridge(t, app)
	resetSDKImpersonationLimit(t)
	t.Cleanup(func() { resetSDKImpersonationLimit(t) })

	for _, kind := range []string{"go public", "go confidential", "typescript public"} {
		t.Run(kind, func(t *testing.T) {
			executable := testenv.Probe(t, kind == "typescript public", "impersonation conformance")
			fixture := newSDKImpersonationFixture(t, app, kind)
			fixture.run(t, kind, executable, server.Listener.Addr().String())
		})
	}
}

// run 验证 SDK 的握手验证、票据交换、身份确认以及明确的撤销操作
func (fixture *sdkImpersonationFixture) run(t *testing.T, kind, executable, dial string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, executable)

	if kind == "typescript public" {
		script, e := filepath.Abs("../../../cerunite-sdk-ts/test/issuer-probe.mjs")

		if e != nil {
			t.Fatal(e)
		}

		command = exec.CommandContext(ctx, executable, script)
	}

	command.Env = append(
		os.Environ(),
		data.StrConcat("CERUNITE_PROBE_DIAL=", dial),
		data.StrConcat("CERUNITE_PROBE_CLIENT=", fixture.client.ID),
		data.StrConcat("CERUNITE_PROBE_SECRET=", fixture.secret),
		data.StrConcat("CERUNITE_PROBE_SUBJECT=", fixture.target.UID),
		data.StrConcat("CERUNITE_PROBE_ACTOR=", fixture.actor.UID),
	)
	stdout, e := command.StdoutPipe()

	if e != nil {
		t.Fatal(e)
	}

	stdin, e := command.StdinPipe()

	if e != nil {
		t.Fatal(e)
	}

	if e = command.Start(); e != nil {
		t.Fatal("SDK probe could not start")
	}

	defer func() { _ = command.Process.Kill(); _ = command.Wait() }()

	// 在将票证释放给 SDK 之前，必须完成证明握手
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 1024), 8192)
	fixture.issueTicket(t, scanner)

	if e = json.NewEncoder(stdin).Encode(map[string]string{"ticket": fixture.envelope.Data.Token}); e != nil {
		t.Fatal("SDK ticket handoff failed")
	}

	stdin.Close()

	if !scanner.Scan() {
		t.Fatal("SDK exchange/revoke result missing")
	}

	var result struct {
		Subject string `json:"subject"`
		Actor   string `json:"actor"`
		Revoked bool   `json:"revoked"`
	}

	if json.Unmarshal(scanner.Bytes(), &result) != nil || result.Subject != fixture.target.UID || result.Actor != fixture.actor.UID || !result.Revoked {
		t.Fatal("SDK identity or termination mismatch")
	}

	if e = command.Wait(); e != nil {
		t.Fatal("SDK probe failed")
	}

	fixture.verifyStoredGrant(t)
}

// verifyStoredGrant 验证实际签发方是否使用了该票据，并撤销了由此产生的授权
func (fixture *sdkImpersonationFixture) verifyStoredGrant(t *testing.T) {
	t.Helper()
	var revoked, consumed bool

	if e := database.E.DB().QueryRow(data.StrConcat(
		"SELECT t.revoked,i.consumed_at IS NOT NULL FROM oidc_tokens t JOIN impersonation_tickets i ON ",
		"i.session_id=t.session_id WHERE i.id=$1",
	), fixture.envelope.Data.Impersonation.ID).Scan(&revoked, &consumed); e != nil || !revoked || !consumed {
		t.Fatal("actual issuer grant did not complete and revoke", e)
	}
}
