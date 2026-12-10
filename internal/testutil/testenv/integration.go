// Package testenv 决定测试对环境中缺少的集成先决条件的反应
package testenv

import (
	"os"
	"strings"
	"testing"

	"go.gh.ink/toolbox/data"
)

// RequireVariable 命名环境变量，该变量以逗号分隔环境承诺设置的变量名称
const RequireVariable = "CERUNITE_TEST_REQUIRE"

// GoProbeVariable 命名用于定位 Go SDK 探针的环境变量
const GoProbeVariable = "CERUNITE_TEST_GO_PROBE"

// NodeVariable 命名用于定位 TypeScript SDK 运行环境的环境变量
const NodeVariable = "CERUNITE_TEST_SDK_NODE"

// missingRequired 返回环境中未设置的第一个承诺的变量
func missingRequired() string {
	for name := range strings.SplitSeq(os.Getenv(RequireVariable), ",") {
		name = strings.TrimSpace(name)

		if name != "" && os.Getenv(name) == "" {
			return name
		}
	}

	return ""
}

// Unavailable 跳过某个集成前提条件缺失的测试，或者当承诺的变量未设置时则失败该测试
func Unavailable(t testing.TB, reason string) {
	t.Helper()

	if name := missingRequired(); name != "" {
		t.Fatalf("%s promises %s, which is not set: %s", RequireVariable, name, reason)
	}

	t.Skip(reason)
}

// Executable 返回名为环境变量的 SDK 探针或解释器，如果环境变量缺失则视为缺少必要的前提条件
func Executable(t testing.TB, variable, purpose string) string {
	t.Helper()
	path := os.Getenv(variable)

	if path == "" {
		Unavailable(t, data.StrConcat("set ", variable, " for ", purpose))
	}

	return path
}

// Probe 返回用于运行 Go SDK 探针或 TypeScript SDK 探针的可执行文件，只需使用测试时使用的那个
func Probe(t testing.TB, typescript bool, purpose string) string {
	t.Helper()

	if typescript {
		return Executable(t, NodeVariable, data.StrConcat("TypeScript ", purpose))
	}

	return Executable(t, GoProbeVariable, data.StrConcat("Go ", purpose))
}
