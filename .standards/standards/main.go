// Package main 首先检查第一方 Go 声明和应用程序错误构造
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// issue 描述一个违反项目规则的源位置
type issue struct {
	Path string `json:"path"`
	Line int    `json:"line"`
	Rule string `json:"rule"`
	Name string `json:"name,omitempty"`
}

// main 扫描选定的源根，并报告标准失败
func main() {
	asJSON := flag.Bool("json", false, "Render machine-readable findings")
	project := flag.String("project", "", "Select project-specific error rules")
	checkFormat := flag.Bool("format", false, "Check canonical Go formatting")
	flag.Parse()
	roots := flag.Args()
	if len(roots) == 0 {
		roots = []string{"."}
	}

	// 收集每个选定源根的发现信息
	findings := []issue{}
	for _, root := range roots {
		projectName := *project
		if projectName == "" {
			projectName = sourceProject(root)
		}
		results, err := scanRoot(root, projectName, *checkFormat)
		if err != nil {
			fmt.Fprintln(os.Stderr, "source scan failed:", root, err)
			os.Exit(2)
		}
		findings = append(findings, results...)
	}

	if *asJSON {
		if err := json.NewEncoder(os.Stdout).Encode(findings); err != nil {
			os.Exit(2)
		}
	} else {
		for _, finding := range findings {
			fmt.Printf("%s:%d: %s %s\n", finding.Path, finding.Line, finding.Rule, finding.Name)
		}
		fmt.Printf("Go standards: %d findings\n", len(findings))
	}
	if len(findings) > 0 {
		os.Exit(1)
	}
}

// scanRoot 检查维护的 Go 源代码及其在一个根目录内的可选格式
func scanRoot(root, project string, checkFormat bool) ([]issue, error) {
	findings := []issue{}
	applicationErrors := project == "cerunite-core" || project == "cerunite-sdk-go" || project == "integration-lab"
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			switch entry.Name() {
			case "node_modules", "dist", ".local", ".cache", ".git", ".standards":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, ".go.inc") {
			return nil
		}

		// 在可选的规范格式化之前进行声明检查
		results, err := inspectFileForProject(path, applicationErrors)
		if err != nil {
			return err
		}
		findings = append(findings, results...)
		if checkFormat && strings.HasSuffix(path, ".go") {
			formatted, err := formattedFile(path)
			if err != nil {
				return err
			}
			if !formatted {
				findings = append(findings, issue{Path: path, Line: 1, Rule: "go-format"})
			}
		}
		return nil
	})
	return findings, err
}

// inspectFile 验证解析后的 Go 源文件是否符合声明和错误规则
func inspectFile(path string) ([]issue, error) {
	return inspectFileForProject(path, false)
}

// formattedFile 验证源代码是否使用规范的 Go 语言格式
func formattedFile(path string) (bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	formatted, err := format.Source(raw)
	return bytes.Equal(raw, formatted), err
}

// inspectFileForProject 检查声明和项目特定的错误结构
func inspectFileForProject(path string, applicationErrors bool) ([]issue, error) {
	positions := token.NewFileSet()
	var source any
	offset := 0
	if strings.HasSuffix(path, ".go.inc") {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		source = append([]byte("package overlay\n"), raw...)
		offset = 1
	}
	file, err := parser.ParseFile(positions, path, source, parser.ParseComments)
	if err != nil {
		return nil, err
	}

	findings := []issue{}
	add := func(node ast.Node, rule, name string) {
		findings = append(findings, issue{Path: filepath.ToSlash(path), Line: positions.Position(node.Pos()).Line - offset, Rule: rule, Name: name})
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(string(raw), "\n")

	// 检查命名声明和匿名函数体
	for _, declaration := range file.Decls {
		switch value := declaration.(type) {
		case *ast.FuncDecl:
			if !functionalComment(value.Doc) {
				add(value, "function-comment", value.Name.Name)
			}
			inspectFunction(value, value.Body, value.Name.Name, path, lines, positions, offset, add)
		case *ast.GenDecl:
			inspectExports(value, add)
		}
	}
	ast.Inspect(file, func(node ast.Node) bool {
		if value, ok := node.(*ast.FuncLit); ok {
			inspectFunction(value, value.Body, "callback", path, lines, positions, offset, add)
		}
		return true
	})

	if !strings.HasSuffix(path, "_test.go") {
		inspectJSONFields(file, add)
	}
	inspectComments(file, add)
	findings = append(findings, inspectLineLengths(path, lines)...)
	if applicationErrors && !strings.HasSuffix(path, "_test.go") && !errorBoundary(path, file.Name.Name) {
		inspectErrors(file, labSentinelFile(path, file.Name.Name), add)
	}
	return findings, nil
}

var jsonFieldName = regexp.MustCompile("^[a-z][a-z0-9]*(_[a-z0-9]+)*$")

// inspectJSONFields 检查结构体标签和响应中的固定字段名，保留业务数据中的动态键
func inspectJSONFields(file *ast.File, add func(ast.Node, string, string)) {
	imports := importedNames(file)
	ast.Inspect(file, func(node ast.Node) bool {
		switch value := node.(type) {
		case *ast.Field:
			if value.Tag == nil {
				return true
			}
			tag, _ := strconv.Unquote(value.Tag.Value)
			name, _, _ := strings.Cut(reflect.StructTag(tag).Get("json"), ",")
			// Turnstile 响应中的错误列表由第三方协议命名
			if name != "" && name != "-" && name != "error-codes" && !jsonFieldName.MatchString(name) {
				add(value, "json-field-name", name)
			}

		// Fiber 的响应映射可以先赋给变量，普通映射只在直接写入响应时检查
		case *ast.CompositeLit:
			if calledFunction(value.Type, imports, 0) == "github.com/gofiber/fiber/v3.Map" {
				inspectResponseKeys(value, add)
			}
		case *ast.CallExpr:
			method, ok := value.Fun.(*ast.SelectorExpr)
			if !ok || method.Sel.Name != "JSON" || len(value.Args) == 0 {
				return true
			}
			object, ok := value.Args[0].(*ast.CompositeLit)
			if !ok {
				return true
			}
			if _, plain := object.Type.(*ast.MapType); plain {
				inspectResponseKeys(object, add)
			}
		}
		return true
	})
}

// inspectResponseKeys 只检查响应对象中直接声明的字符串键
func inspectResponseKeys(object *ast.CompositeLit, add func(ast.Node, string, string)) {
	for _, entry := range object.Elts {
		pair, ok := entry.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, ok := pair.Key.(*ast.BasicLit)
		if !ok || key.Kind != token.STRING {
			continue
		}
		if name, err := strconv.Unquote(key.Value); err == nil && !jsonFieldName.MatchString(name) {
			add(key, "json-field-name", name)
		}
	}
}

// inspectComments 检查完整的评论组中的功能表述是否准确
func inspectComments(file *ast.File, add func(ast.Node, string, string)) {
	for _, group := range file.Comments {
		for _, rule := range commentRules(group.Text()) {
			add(group, rule, "")
		}
	}
}

// inspectLineLengths 报告源行超过可阅读宽度限制
func inspectLineLengths(path string, lines []string) []issue {
	findings := []issue{}
	for index, line := range lines {
		if len([]rune(line)) > 160 {
			findings = append(findings, issue{Path: filepath.ToSlash(path), Line: index + 1, Rule: "line-length"})
		}
	}
	return findings
}

// errorBoundary 将文本错误声明限制在指定的模块包内
func errorBoundary(path, name string) bool {
	directory := filepath.Dir(path)
	if name == "apperrors" {
		root := filepath.Join(directory, "..", "..", "..")
		return directory == filepath.Join(root, "internal", "model", name) && moduleProject(moduleAt(root)) == "cerunite-core"
	}
	return name == "sdkerrors" && filepath.Base(directory) == name && sourceProject(filepath.Dir(directory)) == "cerunite-sdk-go"
}

// labSentinelFile 定位独立模块中的私有哨兵声明
func labSentinelFile(path, packageName string) bool {
	if filepath.Base(path) != "errors.go" || packageName != "main" {
		return false
	}
	directory := filepath.Dir(path)
	if moduleAt(directory) == "cerunite/integration-lab" {
		return true
	}
	internal := filepath.Dir(directory)
	return filepath.Base(directory) == "protocolprobe" && filepath.Base(internal) == "internal" &&
		moduleAt(filepath.Dir(internal)) == "cerunite/integration-probe"
}

// inspectExports 对于导出的声明和公共类型成员，需要单独进行注释
func inspectExports(declaration *ast.GenDecl, add func(ast.Node, string, string)) {
	for _, specification := range declaration.Specs {
		doc := declaration.Doc
		if declaration.Lparen.IsValid() {
			doc = nil
		}
		switch value := specification.(type) {
		case *ast.TypeSpec:
			if value.Doc != nil {
				doc = value.Doc
			}
			if value.Name.IsExported() && !functionalComment(doc) {
				add(value, "export-comment", value.Name.Name)
			}
			inspectTypeMembers(value, add)

		case *ast.ValueSpec:
			if value.Doc != nil {
				doc = value.Doc
			}
			for _, name := range value.Names {
				if name.IsExported() && !functionalComment(doc) {
					add(value, "export-comment", name.Name)
				}
			}
		}
	}
}

// inspectTypeMembers 检查公共类型中命名的接口方法和导出的字段
func inspectTypeMembers(value *ast.TypeSpec, add func(ast.Node, string, string)) {
	var fields *ast.FieldList
	switch shape := value.Type.(type) {
	case *ast.InterfaceType:
		fields = shape.Methods
	case *ast.StructType:
		if value.Name.IsExported() {
			fields = shape.Fields
		}
	}
	if fields == nil {
		return
	}
	for _, field := range fields.List {
		for _, name := range field.Names {
			if name.IsExported() && !functionalComment(field.Doc) && !functionalComment(field.Comment) {
				add(field, "member-comment", name.Name)
			}
		}
	}
}

// functionalComment 区分描述与空文本或工具指令
func functionalComment(group *ast.CommentGroup) bool {
	if group == nil {
		return false
	}
	text := strings.TrimSpace(group.Text())
	if strings.HasPrefix(text, "TODO") || strings.HasPrefix(text, "FIXME") || strings.HasPrefix(text, "nolint") {
		return false
	}
	return (hasChinese(text) || len(strings.Fields(text)) >= 2) && !strings.HasPrefix(text, "@") && !strings.HasPrefix(text, "cspell:")
}

// hasChinese 判断说明文字中是否含有汉字
func hasChinese(text string) bool {
	return strings.ContainsFunc(text, func(r rune) bool { return unicode.Is(unicode.Han, r) })
}

// commentRules 检查第一方数据，独立于行和块注释的界定
func commentRules(text string) []string {
	text = strings.TrimSpace(text)
	if text == "" || text == "Code generated from the API contract. DO NOT EDIT." {
		return nil
	}
	rules := []string{}
	patterns := map[string]string{
		"comment-full-stop":   `[.。](?:\s|$)`,
		"comment-rationale":   `(?i)\b(?:because|so that|otherwise|this avoids|this also|trade-off)\b`,
		"comment-attribution": `(?i)(?:@author\b|\bauthor:|co-authored-by|generated (?:by|with)|[[:alnum:]._%+-]+@[[:alnum:].-]+\.[[:alpha:]]{2,})`,
	}
	for rule, pattern := range patterns {
		if regexp.MustCompile(pattern).MatchString(text) {
			rules = append(rules, rule)
		}
	}

	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "cspell:") && !strings.HasPrefix(line, "nolint:") && !hasChinese(line) {
			rules = append(rules, "comment-language")
			break
		}
	}
	for _, line := range strings.Split(text, "\n") {
		if regexp.MustCompile(`\b(?:TODO|FIXME)\b`).MatchString(line) && !regexp.MustCompile(`^\s*(?:TODO|FIXME)\(issue-[1-9][0-9]*\): \S`).MatchString(line) {
			rules = append(rules, "comment-issue")
			break
		}
	}
	if strings.Count(text, "\n") > 1 || len([]rune(text)) > 200 {
		rules = append(rules, "comment-description-size")
	}
	sort.Strings(rules)
	return rules
}

// inspectFunction 验证有界函数跨度以及可见的责任段落
func inspectFunction(
	node ast.Node, body *ast.BlockStmt, name, path string, lines []string,
	positions *token.FileSet, offset int, add func(ast.Node, string, string),
) {
	if body == nil {
		return
	}
	start := positions.Position(body.Pos()).Line - offset
	end := positions.Position(body.End()).Line - offset
	limit := 60
	if strings.HasSuffix(path, "_test.go") {
		limit = 120
	}
	if end-start+1 > limit {
		add(node, "function-length", name)
	}
	if start >= end {
		return
	}

	// 测量不间断的段落和功能部分描述
	longest, run, comments := 0, 0, 0
	for _, line := range lines[start : end-1] {
		if strings.TrimSpace(line) == "" {
			run = 0
		} else {
			run++
			longest = max(longest, run)
		}
		if strings.HasPrefix(strings.TrimSpace(line), "//") || strings.HasPrefix(strings.TrimSpace(line), "/*") {
			comments++
		}
	}

	if longest > 20 {
		add(node, "function-paragraph", name)
	}
	if end-start >= 40 && comments == 0 {
		add(node, "function-section-comment", name)
	}
}

// sourceProject 从根路径或其模块身份中解决应用错误规则
func sourceProject(root string) string {
	absolute, err := filepath.Abs(root)
	if err != nil {
		return ""
	}
	for directory := absolute; ; directory = filepath.Dir(directory) {
		if project := moduleProject(moduleAt(directory)); project != "" {
			return project
		}
		if filepath.Dir(directory) == directory {
			return filepath.Base(absolute)
		}
	}
}

// moduleAt 读取一个独立模块从其根目录声明的路径
func moduleAt(directory string) string {
	raw, err := os.ReadFile(filepath.Join(directory, "go.mod"))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if path, ok := strings.CutPrefix(line, "module "); ok {
			return strings.TrimSpace(path)
		}
	}
	return ""
}

// moduleProject 通过 Go 模块声明来识别维护的应用程序
func moduleProject(module string) string {
	switch {
	case module == "git.ghink.net/ghink/cerunite-core":
		return "cerunite-core"
	case strings.Contains(module, "cerunite-sdk-go"):
		return "cerunite-sdk-go"
	case strings.Contains(module, "cerunite/"):
		return "integration-lab"
	}
	return ""
}

// importedNames 解析包括别名和点导入在内的规范导入路径
func importedNames(file *ast.File) map[string]string {
	names := map[string]string{}
	for _, imported := range file.Imports {
		path, err := strconv.Unquote(imported.Path.Value)
		if err != nil {
			continue
		}
		name := filepath.Base(path)
		if strings.Contains(path, "/gofiber/fiber/") {
			name = "fiber"
		}
		if imported.Name != nil {
			name = imported.Name.Name
		}
		if name == "." {
			name = fmt.Sprintf(".%s", path)
		}
		names[name] = path
	}
	return names
}

// calledFunction 解决导入的选择器和直接分配的函数别名
func calledFunction(expression ast.Expr, imports map[string]string, depth int) string {
	if depth > 8 {
		return ""
	}
	switch value := expression.(type) {
	case *ast.SelectorExpr:
		if owner, ok := value.X.(*ast.Ident); ok && owner.Obj == nil {
			return strings.Join([]string{imports[owner.Name], value.Sel.Name}, ".")
		}
	case *ast.Ident:
		if value.Obj == nil {
			for name, path := range imports {
				key := strings.Join([]string{path, value.Name}, ".")
				if strings.HasPrefix(name, ".") && knownImportedFunction(key) {
					return key
				}
			}
			return value.Name
		}

		switch declaration := value.Obj.Decl.(type) {
		case *ast.AssignStmt:
			for index, target := range declaration.Lhs {
				if name, ok := target.(*ast.Ident); ok && name.Obj == value.Obj && index < len(declaration.Rhs) {
					return calledFunction(declaration.Rhs[index], imports, depth+1)
				}
			}
		case *ast.ValueSpec:
			for index, name := range declaration.Names {
				if name.Obj == value.Obj && index < len(declaration.Values) {
					return calledFunction(declaration.Values[index], imports, depth+1)
				}
			}
		}
	}
	return ""
}

// knownImportedFunction 通过点导入方式检查的标准函数
func knownImportedFunction(name string) bool {
	switch name {
	case "errors.New", "errors.Join", "fmt.Errorf", "fmt.Sprintf", "fmt.Sprint", "net/http.Error", "os.Exit", "log.Fatal", "log.Fatalf", "log.Fatalln":
		return true
	}
	return false
}

// inspectErrors 拒绝文本应用错误和不受控制的进程终止
func inspectErrors(file *ast.File, labSentinels bool, add func(ast.Node, string, string)) {
	imports := importedNames(file)
	var permitted map[*ast.CallExpr]bool
	if labSentinels {
		permitted = labSentinelDeclarations(file, imports)
	}
	ast.Inspect(file, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		key := calledFunction(call.Fun, imports, 0)
		if key == "errors.New" && !permitted[call] || key == "fmt.Errorf" || strings.HasSuffix(key, "/fiber/v3.NewError") ||
			key == "net/http.Error" && len(call.Args) > 1 && literalMessage(call.Args[1], imports) {
			add(call, "local-application-error", key)
		}
		if file.Name.Name != "main" && (key == "os.Exit" || strings.HasPrefix(key, "log.Fatal")) {
			add(call, "application-exit", key)
		}
		return true
	})

	for _, declaration := range file.Decls {
		function, ok := declaration.(*ast.FuncDecl)
		if !ok || function.Body == nil {
			continue
		}
		inspectErrorFunction(function, imports, add)
	}
}

// labSentinelDeclarations 仅允许在实验室错误文件中使用静态私有哨兵初始化器
func labSentinelDeclarations(file *ast.File, imports map[string]string) map[*ast.CallExpr]bool {
	permitted := make(map[*ast.CallExpr]bool)
	for _, declaration := range file.Decls {
		variables, ok := declaration.(*ast.GenDecl)
		if !ok || variables.Tok != token.VAR {
			continue
		}

		for _, value := range variables.Specs {
			spec := value.(*ast.ValueSpec)
			if len(spec.Names) != 1 || len(spec.Values) != 1 || !strings.HasPrefix(spec.Names[0].Name, "err") {
				continue
			}
			call, ok := spec.Values[0].(*ast.CallExpr)
			if !ok || len(call.Args) != 1 {
				continue
			}

			constructor, direct := call.Fun.(*ast.SelectorExpr)
			message, literal := call.Args[0].(*ast.BasicLit)
			if direct && literal && message.Kind == token.STRING && calledFunction(constructor, imports, 0) == "errors.New" {
				permitted[call] = true
			}
		}
	}
	return permitted
}

// literalMessage 标识直接传递给 HTTP 错误响应的临时文本
func literalMessage(expression ast.Expr, imports map[string]string) bool {
	switch value := expression.(type) {
	case *ast.BasicLit, *ast.BinaryExpr:
		return true
	case *ast.CallExpr:
		name := calledFunction(value.Fun, imports, 0)
		return name == "fmt.Sprintf" || name == "fmt.Sprint"
	}
	return false
}

// inspectErrorFunction 检查文本错误实现和可能导致业务崩溃的路径
func inspectErrorFunction(function *ast.FuncDecl, imports map[string]string, add func(ast.Node, string, string)) {
	ast.Inspect(function.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if ok && calledFunction(call.Fun, imports, 0) == "panic" && function.Name.Name != "init" && !strings.HasPrefix(function.Name.Name, "must") {
			add(call, "application-panic", function.Name.Name)
		}
		returned, ok := node.(*ast.ReturnStmt)
		if !ok {
			return true
		}
		for _, result := range returned.Results {
			if call, ok := result.(*ast.CallExpr); ok && calledFunction(call.Fun, imports, 0) == "errors.Join" {
				add(returned, "unclassified-error-join", function.Name.Name)
			}
			if function.Recv != nil && function.Name.Name == "Error" && isTextualError(result) {
				add(returned, "local-error-type", function.Name.Name)
			}
		}
		return true
	})
}

// isTextualError 在允许委托的包装消息的同时，识别新构建的消息
func isTextualError(expression ast.Expr) bool {
	if call, ok := expression.(*ast.CallExpr); ok {
		if selector, ok := call.Fun.(*ast.SelectorExpr); ok && selector.Sel.Name == "Error" && len(call.Args) == 0 {
			return false
		}
	}
	return true
}
