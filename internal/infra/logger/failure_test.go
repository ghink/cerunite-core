package logger

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// TestCommandFailureIsSanitised 在日志器初始化之前，检查命令错误仍然是有用的
func TestCommandFailureIsSanitised(t *testing.T) {
	var output bytes.Buffer
	cause := apperrors.WithCause(apperrors.ErrConfigurationRead, errors.New("private password"))
	WriteFailure(&output, apperrors.WithResourceID(apperrors.WithContext(cause, "config.read"), "urls.api"))
	var detail apperrors.Diagnostic

	if json.Unmarshal(output.Bytes(), &detail) != nil || strings.Contains(output.String(), "private") {
		t.Fatal("command diagnostic missing or unsafe", output.String())
	}

	if detail.Message != apperrors.ErrConfigurationRead.Error() || detail.Code != apperrors.ErrConfigurationRead.Code() {
		t.Fatal("command diagnostic lost its fault", output.String())
	}

	if len(detail.Operations) != 1 || detail.Operations[0] != "config.read" || len(detail.ResourceIDs) != 1 || len(detail.Causes) != 1 {
		t.Fatal("command diagnostic lost its context", output.String())
	}
}

// TestRequestFailureRetainsOnlyOneCause 验证并发协议回调是否保持单一共享故障
func TestRequestFailureRetainsOnlyOneCause(t *testing.T) {
	ctx, state := WithRequestFailure(context.Background())
	timeout := apperrors.WithContext(context.DeadlineExceeded, "request.lookup")
	var work sync.WaitGroup

	for range 20 {
		work.Go(func() { RetainFailure(ctx, timeout) })
	}

	work.Wait()
	RetainFailure(ctx, context.Canceled)

	if !errors.Is(state.Retained(), timeout) {
		t.Fatal("request failure was overwritten")
	}
}

// TestLoggerDoesNotSampleRequestResults 验证具有相同高量级的消息仍然可以被观察到
func TestLoggerDoesNotSampleRequestResults(t *testing.T) {
	settings := new(config.Config)
	settings.Logging.Level = "info"
	cfg, err := configuration(settings)

	if err != nil || cfg.Sampling != nil {
		t.Fatal("implicit log sampling enabled", err)
	}

	path := filepath.Join(t.TempDir(), "requests.log")
	cfg.OutputPaths = []string{path}
	logger, err := cfg.Build()

	if err != nil {
		t.Fatal(err)
	}

	for range 1000 {
		logger.Info("request completed")
	}

	if err = logger.Sync(); err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(path)

	if err != nil || bytes.Count(raw, []byte("\n")) != 1000 {
		t.Fatal("request records were sampled", err)
	}

	settings.Logging.Level = "error"
	cfg, err = configuration(settings)

	if err != nil || cfg.Level.String() != "error" {
		t.Fatal("configured threshold ignored", err)
	}
}
