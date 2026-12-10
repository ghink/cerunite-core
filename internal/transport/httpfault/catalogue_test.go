package httpfault

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// catalogueEntry 描述了 API 消费者的一个公共失败代码
type catalogueEntry struct {
	// Code 保存响应字段 error_code 中返回的稳定标识符
	Code string `json:"code"`
	// Kind 命名与传输无关的故障类别
	Kind string `json:"kind"`
	// Status 包含用于失败的 HTTP 状态
	Status int `json:"status"`
}

// publicCatalogue 渲染排序后的公共故障代码列表
func publicCatalogue(t *testing.T) []byte {
	t.Helper()
	entries := []catalogueEntry{{"internal_error", apperrors.KindInternal.String(), Status(apperrors.KindInternal)}}

	for _, fault := range apperrors.Faults() {
		if fault.Public() {
			entries = append(entries, catalogueEntry{fault.Code(), fault.Kind().String(), Status(fault.Kind())})
		}
	}

	sort.Slice(entries, func(i, j int) bool { return entries[i].Code < entries[j].Code })
	raw, err := json.MarshalIndent(entries, "", "  ")

	if err != nil {
		t.Fatal(err)
	}

	return append(raw, '\n')
}

// TestPublishedErrorCodesMatchTheCatalogue 验证 contracts/error-codes.json 文件，确保其中列出的公共失败代码与实际情况完全一致
func TestPublishedErrorCodesMatchTheCatalogue(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	path := filepath.Join(filepath.Dir(file), "..", "..", "..", "contracts", "error-codes.json")
	current := publicCatalogue(t)

	if os.Getenv("CERUNITE_UPDATE_ERROR_CODES") == "1" {
		if err := os.WriteFile(path, current, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	published, err := os.ReadFile(path)

	if err != nil || !bytes.Equal(published, current) {
		t.Fatal("contracts/error-codes.json is outdated; run this test with CERUNITE_UPDATE_ERROR_CODES=1 and regenerate the SDKs", err)
	}
}
