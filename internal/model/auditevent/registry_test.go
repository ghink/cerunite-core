package auditevent

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode"

	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n"
)

// eventName 匹配事件名称形式的文本
var eventName = regexp.MustCompile(`^[a-z]+\.[a-z0-9]+(_[a-z0-9]+)*$`)

// auditNamespace 匹配那些命名空间，这些命名空间的每个名称都是审计事件
var auditNamespace = regexp.MustCompile(`^(account|admin|auth|identity|management|oidc|personal)\.`)

// diagnosticCall 判断调用是否只给错误添加操作名称，从而与记录事件的调用区分开
func diagnosticCall(call *ast.CallExpr) bool {
	name := ""
	switch function := call.Fun.(type) {
	case *ast.SelectorExpr:
		name = function.Sel.Name
	case *ast.Ident:
		name = function.Name
	}
	return name == "WithContext" || strings.HasSuffix(name, "Failure")
}

// writtenNames 在一个 Go 源文件中收集审计事件的引用
func writtenNames(t *testing.T, path string, symbols map[string]string, found map[string]bool) {
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution|parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	for _, group := range file.Comments {
		if group.End() >= file.Package {
			break
		}
		for _, comment := range group.List {
			if comment.Text == "//go:build locallab" {
				return
			}
		}
	}
	var stack []ast.Node

	ast.Inspect(file, func(node ast.Node) bool {
		if node == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, node)
		if selector, ok := node.(*ast.SelectorExpr); ok {
			if pkg, ok := selector.X.(*ast.Ident); ok && pkg.Name == "auditevent" {
				if name, exists := symbols[selector.Sel.Name]; exists {
					found[name] = true
				}
			}
		}
		literal, ok := node.(*ast.BasicLit)

		if !ok || literal.Kind != token.STRING {
			return true
		}
		value, err := strconv.Unquote(literal.Value)
		if err != nil || !eventName.MatchString(value) {
			return true
		}

		// 跳过传递给最近诊断辅助函数的操作名称
		for index := len(stack) - 2; index >= 0; index-- {
			if call, ok := stack[index].(*ast.CallExpr); ok {
				if diagnosticCall(call) {
					return true
				}
				break
			}
		}
		found[value] = true
		return true
	})
}

// eventSymbols 读取注册表中分配给审计事件常量的名称
func eventSymbols(t *testing.T) map[string]string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "names.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	names := make(map[string]string)
	ast.Inspect(file, func(node ast.Node) bool {
		if spec, ok := node.(*ast.ValueSpec); ok {
			for index, raw := range spec.Values {
				if literal, ok := raw.(*ast.BasicLit); ok && literal.Kind == token.STRING {
					value, err := strconv.Unquote(literal.Value)

					if err != nil {
						t.Fatal(err)
					}
					names[spec.Names[index].Name] = value
				}
			}
		}
		return true
	})
	return names
}

// backendNames 收集后端中该包外部任何位置写入的事件名称文本
func backendNames(t *testing.T) map[string]bool {
	t.Helper()
	found := map[string]bool{}
	symbols := eventSymbols(t)
	err := filepath.WalkDir(filepath.Join("..", ".."), func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		if filepath.Base(filepath.Dir(path)) == "auditevent" {
			return nil
		}
		writtenNames(t, path, symbols, found)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// TestRegistryMatchesRecordedAuditEvents 将注册表与后端源中的事件名称进行比较
func TestRegistryMatchesRecordedAuditEvents(t *testing.T) {
	found := backendNames(t)
	registered := 0

	// 后端写入的每个审计命名空间的名称都是已注册的
	for name := range found {
		if _, known := Find(name); !known && auditNamespace.MatchString(name) {
			t.Errorf("audit event %q is recorded but missing from the registry", name)
		}
	}

	// 所有已注册的事件都存储在后端某个地方
	for _, group := range Groups() {
		for _, event := range group.Events {
			registered++
			if !found[event.Name] {
				t.Errorf("registered event %q is not recorded anywhere in the backend source", event.Name)
			}
		}
	}
	if registered < 100 {
		t.Fatal("the registry lost most of its events", registered)
	}
}

// TestRegistryNamesEveryEventOnceInBothLanguages 验证身份、标题、目标类型以及每个条目的两个名称
func TestRegistryNamesEveryEventOnceInBothLanguages(t *testing.T) {
	names, headings := map[string]bool{}, map[string]bool{}
	labels := map[string]string{}
	targets := []Target{
		TargetNone, TargetUser, TargetApplication, TargetDynamicApplication, TargetConnector, TargetDelivery,
		TargetInvitation, TargetManagementCredential, TargetPlatformConnection, TargetPlatformIdentity,
		TargetRequest, TargetInstance,
	}

	for _, group := range Groups() {
		if group.ID == "" || headings[group.ID] || len(group.Events) == 0 {
			t.Fatalf("group %q is unnamed, repeated or empty", group.ID)
		}
		headings[group.ID] = true
		checkLabels(t, group.ID, group.Label(i18n.Chinese), group.Label(i18n.English))

		for _, event := range group.Events {
			if names[event.Name] || !eventName.MatchString(event.Name) {
				t.Errorf("event %q is repeated or malformed", event.Name)
			}
			names[event.Name] = true
			if !slices.Contains(targets, event.Target) {
				t.Errorf("event %q names the unknown target kind %q", event.Name, event.Target)
			}

			// 在过滤器中，两个具有相同名称的事件无法区分开来
			chinese, english := event.Label(i18n.Chinese), event.Label(i18n.English)
			checkLabels(t, event.Name, chinese, english)
			for _, label := range []string{chinese, english} {
				if other, taken := labels[label]; taken {
					t.Errorf("events %q and %q share the name %q", other, event.Name, label)
				}
				labels[label] = event.Name
			}
		}
	}
}

// checkLabels 要求中文名称使用中文，英文名称不含汉字且不以句号结尾
func checkLabels(t *testing.T, subject, chinese, english string) {
	t.Helper()
	if chinese == "" || english == "" || chinese == english {
		t.Errorf("%q lacks a name in one language", subject)
	}
	if !strings.ContainsFunc(chinese, func(r rune) bool { return unicode.Is(unicode.Han, r) }) {
		t.Errorf("%q has the Chinese name %q without Chinese text", subject, chinese)
	}
	if strings.ContainsFunc(english, func(r rune) bool { return unicode.Is(unicode.Han, r) }) || strings.HasSuffix(english, ".") {
		t.Errorf("%q has the malformed English name %q", subject, english)
	}
}

// TestDeliverableExcludesRefusals 检查订阅者是否会被提供所有事件，除了那些仅在被拒绝时记录的事件
func TestDeliverableExcludesRefusals(t *testing.T) {
	deliverable := Deliverable()
	if !slices.IsSorted(deliverable) || len(slices.Compact(slices.Clone(deliverable))) != len(deliverable) {
		t.Fatal("deliverable events are unsorted or repeated")
	}

	refusals := 0
	for _, group := range Groups() {
		for _, event := range group.Events {
			if event.FailureOnly {
				refusals++
			}
			if slices.Contains(deliverable, event.Name) == event.FailureOnly {
				t.Errorf("event %q is offered to subscribers contrary to its definition", event.Name)
			}
		}
	}
	for _, name := range []string{"auth.rejected", "oidc.rejected", "oidc.denied", "security.rate_limited", "api.rejected"} {
		if event, known := Find(name); !known || !event.FailureOnly {
			t.Errorf("refusal %q is not registered as recorded only on failure", name)
		}
	}
	if refusals != 8 {
		t.Fatal("unexpected number of refusal events", refusals)
	}
}

// TestGroupsReturnsAnIndependentCopy 验证调用者无法通过列表方式修改注册表
func TestGroupsReturnsAnIndependentCopy(t *testing.T) {
	listed := Groups()
	original := listed[0].Events[0].Name
	listed[0].Events[0].Name = "changed.name"
	listed[0].ID = "changed"

	if again := Groups(); again[0].ID == "changed" || again[0].Events[0].Name != original {
		t.Fatal("a listing shares storage with the registry")
	}
	if _, known := Find("no.such_event"); known {
		t.Fatal("an unregistered name was found")
	}
}
