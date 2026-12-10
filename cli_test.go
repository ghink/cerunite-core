package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// TestCommandArguments 在启动前，检查配置选择，并拒绝格式错误的命令
func TestCommandArguments(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, tc := range []struct {
		args []string
		want error
		path string
	}{
		{[]string{"serve", "--database-port=0"}, apperrors.ErrConfigurationConnections, ""},
		{[]string{"--database-ssl-mode=other", "migrate"}, apperrors.ErrConfigurationConnections, ""},
		{[]string{"admin", "grant", "a1b2c3d4e5f6", "--database-host="}, apperrors.ErrConfigurationConnections, ""},
		{[]string{"--config", "first.yaml", "serve"}, apperrors.ErrConfigurationRead, "first.yaml"},
		{[]string{"migrate", "--config=last.yaml"}, apperrors.ErrConfigurationRead, "last.yaml"},
		{[]string{"admin", "--config", "admin.yaml", "grant", "a1b2c3d4e5f6"}, apperrors.ErrConfigurationRead, "admin.yaml"},
		{[]string{"admin", "revoke", "a1b2c3d4e5f6", "--config", "revoke.yaml"}, apperrors.ErrConfigurationRead, "revoke.yaml"},

		// 无效的语法在打开任何配置文件之前必须失败
		{[]string{"unknown"}, apperrors.ErrCLIUsage, ""},
		{[]string{"serve", "extra"}, apperrors.ErrCLIUsage, ""},
		{[]string{"migrate", "-config", "other.yaml"}, apperrors.ErrCLIUsage, ""},
		{[]string{"keygen", "--config"}, apperrors.ErrCLIUsage, ""},
		{[]string{"keygen", "signing.pem", "extra"}, apperrors.ErrCLIUsage, ""},
		{[]string{"keygen", ""}, apperrors.ErrCLIUsage, ""},
		{[]string{"admin"}, apperrors.ErrCLIAdministratorUsage, ""},
		{[]string{"admin", "unknown"}, apperrors.ErrCLIAdministratorUsage, ""},
		{[]string{"admin", "grant"}, apperrors.ErrCLIAdministratorUsage, ""},
		{[]string{"admin", "grant", "invalid"}, apperrors.ErrCLIAdministratorUsage, ""},
		{[]string{"admin", "revoke", "a1b2c3d4e5f6", "extra"}, apperrors.ErrCLIAdministratorUsage, ""},
	} {
		cmd := newRootCommand()
		cmd.SetArgs(tc.args)
		err := cmd.Execute()
		if !errors.Is(err, tc.want) {
			t.Errorf("arguments %q returned %v, expected %v", tc.args, err, tc.want)
		}

		if tc.path != "" {
			var failed *os.PathError
			if !errors.As(err, &failed) || filepath.Base(failed.Path) != tc.path {
				t.Errorf("arguments %q did not read %q", tc.args, tc.path)
			}
		}
	}
}

// TestHelpAndKeygenWorkBeforeConfiguration 在首次部署之前执行可用的命令
func TestHelpAndKeygenWorkBeforeConfiguration(t *testing.T) {
	t.Chdir(t.TempDir())
	var output bytes.Buffer
	cmd := newRootCommand()
	cmd.SetOut(&output)
	cmd.SetArgs([]string{"admin", "grant", "--help"})
	if err := cmd.Execute(); err != nil || !strings.Contains(output.String(), "admin grant UID") {
		t.Fatal("administrator help was unavailable", err, output.String())
	}

	cmd = newRootCommand()
	cmd.SetOut(&output)
	cmd.SetArgs([]string{"keygen", "--config", "missing.yaml"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"secrets/signing.pem", "secrets/signing.pem.pub"} {
		if _, err := os.Stat(name); err != nil {
			t.Fatal(err)
		}
	}
}
