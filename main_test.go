package main

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// TestStartupFailureReportsOneSafeDiagnostic 在孤立的进程中执行真正的命令边界
func TestStartupFailureReportsOneSafeDiagnostic(t *testing.T) {
	if os.Getenv("CERUNITE_DIAGNOSTIC_CHILD") == "1" {
		os.Args = []string{"cerunite", "--config", os.Getenv("CERUNITE_DIAGNOSTIC_PATH")}
		main()
		return
	}
	command := exec.Command(os.Args[0], "-test.run=^TestStartupFailureReportsOneSafeDiagnostic$")
	command.Env = append(
		os.Environ(),
		"CERUNITE_DIAGNOSTIC_CHILD=1",
		data.StrConcat("CERUNITE_DIAGNOSTIC_PATH=", filepath.Join(t.TempDir(), "private-password.yaml")),
	)

	stdout, err := command.Output()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Fatal("startup did not fail", err)
	}
	if len(stdout) != 0 {
		t.Fatal("startup failure wrote to standard output")
	}
	raw := exit.Stderr
	var detail apperrors.Diagnostic
	if json.Unmarshal(raw, &detail) != nil || detail.Message != apperrors.ErrConfigurationRead.Error() || !slices.Contains(detail.Operations,
		"startup.config") || !slices.Contains(detail.Operations, "config.read") || len(detail.Causes) < 2 || strings.Contains(string(raw), "private-password") {
		t.Fatal("startup diagnostic missing or unsafe", string(raw))
	}
}

// TestShutdownStopsScheduledWorkBeforeDrainingRequests 验证在 HTTP 引流期间没有可开始的预定批次
func TestShutdownStopsScheduledWorkBeforeDrainingRequests(t *testing.T) {
	app := fiber.New()
	var order []string
	app.Hooks().OnPreShutdown(func() error {
		order = append(order, "http")
		return nil
	})

	if err := shutdown(app, func() { order = append(order, "tasks") }); err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(order, []string{"tasks", "http"}) {
		t.Fatal("scheduled work was not stopped before the HTTP drain", order)
	}
}
