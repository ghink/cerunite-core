package security

import (
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"go.gh.ink/toolbox/data"
)

// TestInstallSigningPairPreservesExistingFiles 验证碰撞回滚和成功的重试操作
func TestInstallSigningPairPreservesExistingFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "signing.pem")
	if err := os.WriteFile(path, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := installSigningPair(path, []byte("private fixture"), []byte("public fixture")); !errors.Is(err, os.ErrExist) {
		t.Fatalf("private collision returned %v", err)
	}
	if _, err := os.Stat(data.StrConcat(path, ".pub")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("public key was left after the private collision")
	}
	if raw, err := os.ReadFile(path); err != nil || string(raw) != "existing" {
		t.Fatal("existing key was changed")
	}

	// 在消除冲突后，相同的路径可以接受完整的配对
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := installSigningPair(path, []byte("private fixture"), []byte("public fixture")); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{path: "PRIVATE KEY", data.StrConcat(path, ".pub"): "PUBLIC KEY"} {
		raw, err := os.ReadFile(path)
		block, _ := pem.Decode(raw)
		if err != nil || block == nil || block.Type != want {
			t.Fatalf("expected a complete %s PEM", want)
		}
	}
}
