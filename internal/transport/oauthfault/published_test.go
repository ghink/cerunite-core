package oauthfault

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httpfault"
)

// publishedFault 描述了 OAuth 错误，当发生失败时，会按照自己的协议代码进行响应
type publishedFault struct {
	// Fault 保持故障的稳定代码
	Fault string `json:"fault"`
	// Error 持有响应中发送的 OAuth 错误代码
	Error string `json:"error"`
	// Status 保持响应的 HTTP 状态
	Status int `json:"status"`
}

// publishedStatus 描述了 OAuth 错误，如果没有自己的协议代码，则采用何种方式响应失败
type publishedStatus struct {
	// Status 保留失败类别的 HTTP 状态
	Status int `json:"status"`
	// Error 持有响应中发送的 OAuth 错误代码
	Error string `json:"error"`
}

// publishedErrors 描述协议端点的每个 OAuth 错误响应
type publishedErrors struct {
	// Faults 列出带有自身协议代码的失败情况
	Faults []publishedFault `json:"faults"`
	// Statuses 通过 HTTP 状态码列出所有其他失败的协议代码
	Statuses []publishedStatus `json:"statuses"`
}

// describeErrors 显示 OAuth 错误代码以及协议端点返回的状态信息
func describeErrors(t *testing.T) []byte {
	t.Helper()
	described := publishedErrors{}

	for _, wire := range wireFaults {
		response := Describe(wire.fault)
		described.Faults = append(described.Faults, publishedFault{wire.fault.Code(), response.Code, response.Status})
	}

	// 每个其他故障都会通过其类的状态来响应，包括一个没有故障的描述
	statuses := map[int]bool{httpfault.Status(apperrors.KindInternal): true}

	for _, fault := range apperrors.Faults() {
		statuses[httpfault.Status(fault.Kind())] = true
	}

	for status := range statuses {
		described.Statuses = append(described.Statuses, publishedStatus{status, ForStatus(status).Code})
	}

	sort.Slice(described.Faults, func(i, j int) bool { return described.Faults[i].Fault < described.Faults[j].Fault })
	sort.Slice(described.Statuses, func(i, j int) bool { return described.Statuses[i].Status < described.Statuses[j].Status })
	raw, err := json.MarshalIndent(described, "", "  ")

	if err != nil {
		t.Fatal(err)
	}

	return append(raw, '\n')
}

// TestPublishedOAuthErrorsMatchTheResponses 核对 contracts/oauth-errors.json 中的 OAuth 错误码与协议端点实际返回的错误码是否完全一致
func TestPublishedOAuthErrorsMatchTheResponses(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	path := filepath.Join(filepath.Dir(file), "..", "..", "..", "contracts", "oauth-errors.json")
	current := describeErrors(t)

	if os.Getenv("CERUNITE_UPDATE_OAUTH_ERRORS") == "1" {
		if err := os.WriteFile(path, current, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	published, err := os.ReadFile(path)

	if err != nil || !bytes.Equal(published, current) {
		t.Fatal("contracts/oauth-errors.json is outdated; review the change and run this test with CERUNITE_UPDATE_OAUTH_ERRORS=1", err)
	}
}
