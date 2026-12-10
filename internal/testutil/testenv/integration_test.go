package testenv

import (
	"strings"
	"testing"

	"go.gh.ink/toolbox/data"
)

// recorder 检测前提条件检查如何结束测试
type recorder struct {
	testing.TB
	skipped string
	failed  string
}

// Helper 由于记录器不按行报告内容，因此不标记框架
func (r *recorder) Helper() {}

// Skip 记录跳过测试的原因
func (r *recorder) Skip(args ...any) {
	r.skipped = args[0].(string)
}

// Fatalf 记录测试失败
func (r *recorder) Fatalf(format string, args ...any) {
	r.failed = format
}

// TestMissingPrerequisiteFailsOnlyWhenPromised 验证一个缺失的先决条件仅在环境承诺的情况下才会失败
func TestMissingPrerequisiteFailsOnlyWhenPromised(t *testing.T) {
	const probe = "CERUNITE_TEST_FIXTURE_PROBE"
	t.Setenv(RequireVariable, "")
	t.Setenv(probe, "")
	optional := &recorder{}

	if Executable(optional, probe, "a fixture") != "" || optional.failed != "" {
		t.Fatal("an optional missing probe did not skip")
	}

	if !strings.Contains(optional.skipped, probe) {
		t.Fatal("the skip does not name the missing variable")
	}

	// 关于另一个变量的承诺得以履行，从而保留了跳过操作
	t.Setenv("CERUNITE_TEST_FIXTURE_STORE", "configured")
	t.Setenv(RequireVariable, "CERUNITE_TEST_FIXTURE_STORE")
	unrelated := &recorder{}
	Unavailable(unrelated, data.StrConcat("set ", probe))

	if unrelated.failed != "" || unrelated.skipped == "" {
		t.Fatal("a kept promise turned an unrelated skip into a failure")
	}

	t.Setenv(RequireVariable, data.StrConcat("CERUNITE_TEST_FIXTURE_STORE, ", probe))
	required := &recorder{}
	Unavailable(required, data.StrConcat("set ", probe))

	if required.failed == "" {
		t.Fatal("a promised missing prerequisite did not fail")
	}

	t.Setenv(probe, "/fixture/probe")
	present := &recorder{}

	if Executable(present, probe, "a fixture") != "/fixture/probe" || present.failed != "" || present.skipped != "" {
		t.Fatal("a configured probe was not returned")
	}
}

// TestProbeRequiresOnlyTheSelectedSDK 验证某个 SDK 的探测既不需要也不被另一个 SDK 失败
func TestProbeRequiresOnlyTheSelectedSDK(t *testing.T) {
	t.Setenv(NodeVariable, "/fixture/node")
	t.Setenv(GoProbeVariable, "")
	t.Setenv(RequireVariable, NodeVariable)
	typescript := &recorder{}

	if Probe(typescript, true, "fixture conformance") != "/fixture/node" || typescript.skipped != "" || typescript.failed != "" {
		t.Fatal("the configured runtime of the TypeScript probes was not returned")
	}

	compiled := &recorder{}

	if Probe(compiled, false, "fixture conformance") != "" || compiled.failed != "" {
		t.Fatal("a Go probe that was not promised did not skip")
	}

	if !strings.Contains(compiled.skipped, GoProbeVariable) || !strings.Contains(compiled.skipped, "Go fixture conformance") {
		t.Fatal("the skip does not name the Go probe and its purpose")
	}

	t.Setenv(RequireVariable, data.StrConcat(NodeVariable, ",", GoProbeVariable))
	promised := &recorder{}
	Probe(promised, false, "fixture conformance")

	if promised.failed == "" {
		t.Fatal("a promised Go probe that is missing did not fail")
	}
}
