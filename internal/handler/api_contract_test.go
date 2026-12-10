package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/testutil/testenv"
	"go.gh.ink/toolbox/data"
)

// contractProbeTimeout 限制一次契约探测的调用次数
const contractProbeTimeout = 120 * time.Second

// contractResult 报告契约调查所观察到的内容
type contractResult struct {
	// Success 报告称每个操作都按照其契约声明的方式进行了操作
	Success bool `json:"success"`
	// Operations 统计已记录的操作数量
	Operations int `json:"operations"`
	// Returned 统计那些成功响应符合声明格式的操作
	Returned int `json:"returned"`
	// Binary 命名那些返回了下载操作的
	Binary []string `json:"binary"`
	// Recorded 检查所有符合其声明格式的 JSON 响应体
	Recorded []contractRecording `json:"recorded"`
	// Unfilled 为每个响应中留空的结构集合命名
	Unfilled []string `json:"unfilled"`
	// Refused 命名那些被拒绝的操作
	Refused map[string]string `json:"refused"`
	// Problems 列出与契约的所有差异
	Problems []string `json:"problems"`
}

// contractRecording 持有一个响应体，该实例对操作进行了响应
type contractRecording struct {
	// Operation 命名已编目的操作
	Operation string `json:"operation"`
	// Body 将响应体作为实例发送的内容
	Body string `json:"body"`
}

// bindingReport 总结了对 Go 绑定进行的验证内容
type bindingReport struct {
	// Bindings 统计 Go SDK 绑定的操作数量
	Bindings int `json:"bindings"`
	// Live 统计与实例相关的绑定数量
	Live int `json:"live"`
	// Decoded 统计解码为特定绑定响应所记录的回应数量
	Decoded int `json:"decoded"`
}

// contractRefusals 指定那些操作，其成功无法由探针实现，每个操作都需要提供稳定的代码作为回应
var contractRefusals = map[string]string{
	// 只有平台能够确认其管理的微程序的授权情况
	"postAdminMiniProgramsByIdActivate": "platform_authorisation_changed",
}

// runContractProbe 对测试数据执行 TypeScript 契约检测，并解码其检测结果
func runContractProbe(t *testing.T, node string, fixture contractFixture) contractResult {
	t.Helper()
	input, err := json.Marshal(fixture)

	if err != nil {
		t.Fatal(err)
	}

	probe, err := filepath.Abs("../../../cerunite-sdk-ts/test/api-contract-probe.mjs")

	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), contractProbeTimeout)
	defer cancel()
	command := exec.CommandContext(ctx, node, probe)
	command.Stdin = bytes.NewReader(input)
	command.Stderr = os.Stderr
	output, err := command.Output()
	var result contractResult

	if json.Unmarshal(output, &result) != nil {
		t.Fatalf("browser API contract probe produced no report: %v", err)
	}

	return result
}

// TestBrowserAPIContract 通过 TypeScript SDK 对隔离实例执行每个已编目的浏览器操作
func TestBrowserAPIContract(t *testing.T) {
	node := testenv.Probe(t, true, "browser API contract conformance")
	base := newBoundaryFixture(t)
	useContractStorage(t)
	codes, mail := &contractInbox{}, &contractInbox{}
	go codes.collect(newCodeGateway(t))
	_, delivered := factorNoticeSMTP(t)
	go mail.collect(delivered)
	administrator, userID := seedContractAdministrator(t, "+8613800138000", "contract-administrator@example.test", "Contract-probe-2026!")
	passwordless, _ := seedContractAdministrator(t, "+8613700137000", "contract-passwordless@example.test", "")
	fixture := contractFixture{
		Origin:             contractBridge(t, base.app, codes, mail).URL,
		Application:        base.client.ID,
		Administrator:      administrator,
		Passwordless:       passwordless,
		Own:                seedContractHoldings(t, userID, administrator.UID, base.client.ID),
		Subject:            seedContractSubject(t, base.client.ID),
		DynamicApplication: seedExpiredDiscovery(t, base),
	}
	result := runContractProbe(t, node, fixture)

	if !result.Success || len(result.Problems) > 0 {
		t.Fatalf("browser API contract differs in %d places:\n%s", len(result.Problems), strings.Join(result.Problems, "\n"))
	}

	requireContractCoverage(t, result)
	t.Run("Go bindings", func(t *testing.T) { testGoBindings(t, fixture.Origin, result) })
}

// testGoBindings 调用类型化的 Go 绑定到实例，并解码每个操作的记录响应
func testGoBindings(t *testing.T, origin string, result contractResult) {
	probe := testenv.Probe(t, false, "API binding conformance")
	administrator, _ := seedContractAdministrator(t, "+8613600136000", "contract-bindings@example.test", "Contract-bindings-2026!")
	input, err := json.Marshal(map[string]any{"administrator": administrator, "recorded": result.Recorded})

	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), contractProbeTimeout)
	defer cancel()
	command := exec.CommandContext(ctx, probe)
	command.Env = append(os.Environ(), "CERUNITE_PROBE_MODE=api", data.StrConcat("CERUNITE_PROBE_ORIGIN=", origin))
	command.Stdin = bytes.NewReader(input)
	command.Stderr = os.Stderr
	output, err := command.Output()
	var report bindingReport

	if err != nil || json.Unmarshal(output, &report) != nil {
		t.Fatalf("Go bindings differ from the instance: %v", err)
	}

	// 验证每个操作都有绑定，且每份已记录的响应都能通过对应绑定解码
	if report.Bindings != result.Operations || report.Decoded != len(result.Recorded) || report.Live == 0 {
		t.Fatalf("Go probe covered %d bindings and decoded %d of %d responses", report.Bindings, report.Decoded, len(result.Recorded))
	}

	t.Logf("%d bindings: %d called against the instance, %d recorded responses decoded", report.Bindings, report.Live, report.Decoded)
}

// requireContractCoverage 要求每个操作都返回其声明的形态，但以下情况除外：
func requireContractCoverage(t *testing.T, result contractResult) {
	t.Helper()

	if result.Operations == 0 || result.Returned+len(result.Refused) != result.Operations {
		t.Fatalf("contract probe covered %d returned and %d refused of %d operations", result.Returned, len(result.Refused), result.Operations)
	}

	// 未列出的拒绝将允许操作未被注意到地离开被检查的集合
	for operation, code := range result.Refused {
		if contractRefusals[operation] != code {
			t.Fatalf("operation %s answered the refusal %s, which is not an agreed exception", operation, code)
		}
	}

	if len(result.Refused) != len(contractRefusals) {
		t.Fatalf("contract probe refused %d operations, %d are agreed exceptions", len(result.Refused), len(contractRefusals))
	}

	// 一个空的集合会隐藏其条目的成员，因此每个条目都必须有相应的响应来填充
	if len(result.Unfilled) > 0 {
		t.Fatalf("no response filled these collections, whose entries were never checked:\n%s", strings.Join(result.Unfilled, "\n"))
	}

	// 每个操作都会返回一个下载结果或响应体，供其他 SDK 进行解码
	recorded := map[string]bool{}

	for _, response := range result.Recorded {
		recorded[response.Operation] = true
	}

	if len(recorded)+len(result.Binary) != result.Returned {
		t.Fatalf("contract probe recorded %d operations and %d downloads of %d that returned", len(recorded), len(result.Binary), result.Returned)
	}

	t.Logf("%d operations: %d returned the declared shape, %d answered an agreed refusal", result.Operations, result.Returned, len(result.Refused))
}
