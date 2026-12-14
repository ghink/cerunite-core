package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestDeclarationComments 验证未记录的声明，并拒绝不规范的标点符号
func TestDeclarationComments(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sample.go")
	source := "package sample\n// Documented 执行指定操作\nfunc Documented() {}\nfunc Missing() {}\n// Bad 以句号结尾。\nfunc Bad() {}\ntype Public struct{}\n"
	if err := os.WriteFile(path, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	issues, err := inspectFile(path)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, issue := range issues {
		counts[issue.Rule]++
	}
	if counts["function-comment"] != 1 || counts["export-comment"] != 1 || counts["comment-full-stop"] != 1 {
		t.Fatalf("unexpected findings: %+v", issues)
	}
}

// TestApplicationConstruction 验证本地文本错误无法绕过常见的错误包
func TestApplicationConstruction(t *testing.T) {
	source := `package sample
import ("errors"; "fmt"; "github.com/gofiber/fiber/v3")
func run() { errors.New("bad"); fmt.Errorf("bad"); fiber.NewError(400, "bad"); apperrors.WithContext(apperrors.ErrDenied, "sample") }
`
	parsed, err := parser.ParseFile(token.NewFileSet(), "sample.go", source, 0)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	inspectErrors(parsed, false, func(_ ast.Node, _, _ string) { count++ })
	if count != 3 {
		t.Fatalf("error constructors: got %d want 3", count)
	}
}

// TestIndependentCoreCheckout 验证应用错误，这些检查不依赖于检查目录名称
func TestIndependentCoreCheckout(t *testing.T) {
	path := filepath.Join(t.TempDir(), "work.go")
	source := "package sample\nimport \"fmt\"\n// Work 返回错误\nfunc Work() error { return fmt.Errorf(\"bad\") }\n"
	if err := os.WriteFile(path, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	findings, err := inspectFileForProject(path, true)
	if err != nil || len(findings) != 1 || findings[0].Rule != "local-application-error" {
		t.Fatal("independent checkout bypassed error construction checks", findings, err)
	}
	formatted, err := formattedFile(path)
	if err != nil || formatted {
		t.Fatal("non-canonical formatting was not detected", err)
	}
}

// inspectFixture 为孤立的应用源测试数据返回检测结果
func inspectFixture(t *testing.T, name, source string) []issue {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	findings, err := inspectFileForProject(path, true)
	if err != nil {
		t.Fatal(err)
	}
	return findings
}

// findingCount 不依赖源遍历顺序，统计一条规则
func findingCount(findings []issue, rule string) int {
	count := 0
	for _, finding := range findings {
		if finding.Rule == rule {
			count++
		}
	}
	return count
}

// TestJSONFieldNames 区分接口字段、第三方协议字段和普通映射键
func TestJSONFieldNames(t *testing.T) {
	const source = `package sample
import web "github.com/gofiber/fiber/v3"
type record struct {
	ClientID string "json:\"client_id,omitempty\""
	UserID string "json:\"userId\""
	Codes []string "json:\"error-codes\""
}
func send(c web.Ctx) {
	options := map[string]string{"rpId": "example.test"}
	c.JSON(web.Map{"publicKey": options, "challenge_id": "value"})
	c.JSON(map[string]any{"CreatedAt": 0})
}`
	findings := inspectFixture(t, "response.go", source)
	if findingCount(findings, "json-field-name") != 3 {
		t.Fatal("unexpected JSON field checks", findings)
	}
}

// TestFunctionResponsibilityLimits 涵盖生产、测试以及匿名函数范围
func TestFunctionResponsibilityLimits(t *testing.T) {
	for _, fixture := range []struct {
		name, opening string
		lines         int
	}{
		{"work.go", "func work() {", 60},
		{"work_test.go", "func work() {", 120},
		{"callback.go", "var work = func() {", 60},
	} {
		findings := inspectFixture(t, fixture.name, fmt.Sprint(
			"package sample\n// work 更新数据\n", fixture.opening, "\n", strings.Repeat("value++\n", fixture.lines),
			"}\n",
		))
		for _, rule := range []string{"function-length", "function-paragraph", "function-section-comment"} {
			if findingCount(findings, rule) != 1 {
				t.Fatalf("%s did not reject %s: %+v", fixture.name, rule, findings)
			}
		}
	}
}

// TestShortParagraphsAndLongLines 区分分割函数的工作和密集源
func TestShortParagraphsAndLongLines(t *testing.T) {
	work := strings.Repeat("value++\n", 15)
	findings := inspectFixture(t, "work.go", fmt.Sprint("package sample\n// work 更新数据\nfunc work() {\n", work, "\n// 更新剩余数据\n", work, "}\n"))
	if len(findings) != 0 {
		t.Fatal("bounded paragraphs were rejected", findings)
	}
	findings = inspectFixture(t, "work.go", fmt.Sprint("package sample\nvar value = `", strings.Repeat("x", 161), "`\n"))
	if findingCount(findings, "line-length") != 1 {
		t.Fatal("long source line was accepted", findings)
	}
}

// TestCommentsRejectNarrativeDirectivesAndAttribution 检查完整的评论组
func TestCommentsRejectNarrativeDirectivesAndAttribution(t *testing.T) {
	for _, fixture := range []struct{ comment, rule string }{
		{"/* Ends with punctuation. */", "comment-full-stop"},
		{"// Loads a value. Keeps another", "comment-full-stop"},
		{"// Loads because the cache is shared", "comment-rationale"},
		{"// TODO fix later", "comment-issue"},
		{"// FIXME(owner): fix later", "comment-issue"},
		{"// Generated by fixture", "comment-attribution"},
		{"// First line\n// Second line\n// Third line", "comment-description-size"},
		{"// nolint:unused", "function-comment"},
		{"// Reads the value", "comment-language"},
	} {
		findings := inspectFixture(t, "work.go", fmt.Sprint("package sample\n", fixture.comment, "\nfunc work() {}\n"))
		if findingCount(findings, fixture.rule) != 1 {
			t.Fatalf("comment rule %s failed: %+v", fixture.rule, findings)
		}
	}

	// 验证已接受的议题参考和生成的标记
	if rules := commentRules("TODO(issue-123): 跟踪测试样例修复"); len(rules) != 0 {
		t.Fatal("issue reference syntax was rejected", rules)
	}
	if rules := commentRules("Code generated from the API contract. DO NOT EDIT."); len(rules) != 0 {
		t.Fatal("the unattributed generated-file marker was rejected", rules)
	}
}

// TestExportedMembersNeedIndividualDescriptions 检查分组声明和公共成员
func TestExportedMembersNeedIndividualDescriptions(t *testing.T) {
	findings := inspectFixture(t, "work.go", `package sample
// Values records public constants
const ( Alpha = 1; Beta = 2 )
// Public stores public values
type Public struct { Name string }
// Reader reads values
type Reader interface { Read() }
`)
	if findingCount(findings, "export-comment") != 2 || findingCount(findings, "member-comment") != 2 {
		t.Fatal("group or member documentation was inherited", findings)
	}
}

// TestErrorImportResolution 拒绝使用别名和指定的错误构造函数
func TestErrorImportResolution(t *testing.T) {
	for _, source := range []string{
		`import errorlib "errors"; func work() { errorlib.New("fixture") }`,
		`import . "errors"; func work() { New("fixture") }`,
		`import "errors"; func work() { create := errors.New; create("fixture") }`,
		`import f "fmt"; var create = f.Errorf; func work() { create("fixture") }`,
		`import h "net/http"; func work() { h.Error(nil, "fixture", 400) }`,
	} {
		findings := inspectFixture(t, "work.go", fmt.Sprint("package sample\n", source))
		if findingCount(findings, "local-application-error") != 1 {
			t.Fatal("textual error constructor bypassed import resolution", findings)
		}
	}
}

// TestApplicationFailureBoundaries 检查本地文本类型并处理终止操作
func TestApplicationFailureBoundaries(t *testing.T) {
	findings := inspectFixture(t, "work.go", `package sample
import ("errors"; "log"; "os")
type failure string
func (e failure) Error() string { return string(e) }
func work() error { log.Fatal("fixture"); os.Exit(1); panic("fixture"); return errors.Join(nil, nil) }
`)
	for rule, count := range map[string]int{"local-error-type": 1, "application-exit": 2, "application-panic": 1, "unclassified-error-join": 1} {
		if findingCount(findings, rule) != count {
			t.Fatalf("%s bypassed the boundary: %+v", rule, findings)
		}
	}
}

// TestProjectModuleIdentity 对重命名的后端和 SDK 版本应用错误规则
func TestProjectModuleIdentity(t *testing.T) {
	for module, project := range map[string]string{
		"git.ghink.net/ghink/cerunite-core":   "cerunite-core",
		"git.ghink.net/ghink/cerunite-sdk-go": "cerunite-sdk-go",
		"cerunite/integration-lab":            "integration-lab",
	} {
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte(fmt.Sprint("module ", module, "\n")), 0600); err != nil {
			t.Fatal(err)
		}
		if actual := sourceProject(root); actual != project {
			t.Fatalf("module %s selected %s", module, actual)
		}
	}
}

// TestMappedProtocolFailuresAndDelegatingWrappersRemainAllowed 保留机密边界渲染
func TestMappedProtocolFailuresAndDelegatingWrappersRemainAllowed(t *testing.T) {
	findings := inspectFixture(t, "work.go", `package sample
import "net/http"
type failure struct { cause error }
// Error 返回分类后的错误消息
func (e failure) Error() string { return e.cause.Error() }
// respond 输出分类后的错误
func respond(err error) { http.Error(nil, err.Error(), 500) }
`)
	if len(findings) != 0 {
		t.Fatal("classified error mapping was rejected", findings)
	}
}

// TestDotImportsDoNotHideOtherConstructorsOrBuiltins 检查多个点导入，然后引发恐慌
func TestDotImportsDoNotHideOtherConstructorsOrBuiltins(t *testing.T) {
	findings := inspectFixture(t, "work.go", `package sample
import (. "errors"; . "fmt")
// work constructs rejected failures
func work() { New("fixture"); Errorf("fixture"); panic("fixture") }
`)
	if findingCount(findings, "local-application-error") != 2 || findingCount(findings, "application-panic") != 1 {
		t.Fatal("dot imports hid a checked operation", findings)
	}
}

// TestErrorPackageNamesCannotDisableChecks 拒绝未识别的本地哨兵包
func TestErrorPackageNamesCannotDisableChecks(t *testing.T) {
	findings := inspectFixture(t, "work.go", `package sdkerrors
import "errors"
// work creates a local failure
func work() error { return errors.New("fixture") }
`)
	if findingCount(findings, "local-application-error") != 1 {
		t.Fatal("package name bypassed the module boundary", findings)
	}
}

// TestCoreErrorDirectory 仅允许在核心模块中的模型包内使用应用哨兵
func TestCoreErrorDirectory(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module git.ghink.net/ghink/cerunite-core\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		directory string
		allowed   bool
	}{
		{"internal/model/apperrors", true},
		{"internal/apperrors", false},
		{"nested/internal/model/apperrors", false},
	} {
		if got := errorBoundary(filepath.Join(root, tc.directory, "errors.go"), "apperrors"); got != tc.allowed {
			t.Errorf("error boundary for %s = %t, want %t", tc.directory, got, tc.allowed)
		}
	}
}

// TestLabSentinelBoundary 仅允许在指定模块文件中使用静态私有哨兵
func TestLabSentinelBoundary(t *testing.T) {
	const source = `package main
import ("errors"; "fmt")
const message = "fixture"
var errFixture = errors.New("fixture")
var errComputed = errors.New(message)
var errFormatted = fmt.Errorf("fixture")
// dynamic constructs an error while running the fixture
func dynamic() error { return errors.New("runtime") }
// joined returns a failure without an application classification
func joined() error { return errors.Join(errFixture, errComputed) }
`

	for _, fixture := range []struct {
		module       string
		path         string
		constructors int
	}{
		{"cerunite/integration-lab", "errors.go", 3},
		{"cerunite/integration-probe", "internal/protocolprobe/errors.go", 3},
		{"cerunite/integration-lab", "other/errors.go", 4},
		{"cerunite/integration-probe", "internal/protocolprobe/run.go", 4},
		{"cerunite/integration-samples", "errors.go", 4},
	} {

		root := t.TempDir()
		path := filepath.Join(root, fixture.path)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte(fmt.Sprint("module ", fixture.module, "\n")), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(source), 0600); err != nil {
			t.Fatal(err)
		}

		findings, err := inspectFileForProject(path, true)
		if err != nil || findingCount(findings, "local-application-error") != fixture.constructors ||
			findingCount(findings, "unclassified-error-join") != 1 {
			t.Fatalf("%s %s: unexpected findings: %v (%v)", fixture.module, fixture.path, findings, err)
		}
	}
}
