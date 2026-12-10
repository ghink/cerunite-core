// Package main 记录发布评审中比较的声明和协议名称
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
	"sort"
	"strconv"
	"strings"
)

// declaration 检查源文件中被评审的项目及其声明的内容
type declaration struct {
	// Path 定位被检查根目录下源文件
	Path string `json:"path"`
	// Name 标识声明，或字段或成员名称的所有者
	Name string `json:"name"`
	// Signature 持有声明的类型、标记字段或成员名称
	Signature string `json:"signature"`
}

// wireNames 记录后端收发的协议字段名，供包内部核对
type wireNames struct {
	// Fields 列出结构字段，这些字段用于 JSON、YAML 或配置解码
	Fields []declaration `json:"fields"`
	// Keys 列出作为映射字面量编写的 JSON 对象的成员名称
	Keys []declaration `json:"keys"`
}

// main 打印库的公共声明或后端协议的名称
func main() {
	root := flag.String("root", "", "Select the Go source root")
	public := flag.Bool("public", false, "List the public package declarations of a library")
	wire := flag.Bool("wire", false, "List the tagged fields and map literal member names of a backend")
	flag.Parse()

	if *root == "" || *public == *wire {
		os.Stderr.WriteString("API inventory requires --root and either --public or --wire\n")
		os.Exit(2)
	}

	var output any
	var err error

	if *public {
		output, err = inventory(*root, true)
	} else {
		output, err = wireInventory(*root)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "API inventory failed: %s\n", err.Error())
		os.Exit(1)
	}

	if json.NewEncoder(os.Stdout).Encode(output) != nil {
		os.Exit(1)
	}
}

// sourceFiles 列出了根目录下的 Go 源文件，不包括测试文件、测试支持包以及库的内部包
func sourceFiles(root string, public bool) ([]string, error) {
	files := []string{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if entry.IsDir() {
			hidden := strings.HasPrefix(entry.Name(), ".") && path != root
			private := public && entry.Name() == "internal"
			support := strings.HasPrefix(entry.Name(), "test") && path != root

			if hidden || private || support || entry.Name() == "vendor" || entry.Name() == "node_modules" {
				return filepath.SkipDir
			}

			return nil
		}

		if strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") {
			files = append(files, path)
		}

		return nil
	})
	return files, err
}

// ordered 按声明排序，与访问来源的顺序无关
func ordered(entries []declaration) []declaration {
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Path != entries[j].Path {
			return entries[i].Path < entries[j].Path
		}

		if entries[i].Name != entries[j].Name {
			return entries[i].Name < entries[j].Name
		}

		return entries[i].Signature < entries[j].Signature
	})
	return entries
}

// relative 重写声明路径，使其从被检查的根节点开始
func relative(root, path string, entries []declaration) error {
	local, err := filepath.Rel(root, path)

	if err != nil {
		return err
	}

	for index := range entries {
		entries[index].Path = filepath.ToSlash(local)
	}

	return nil
}

// inventory 收集并整理库的公共声明
func inventory(root string, public bool) ([]declaration, error) {
	files, err := sourceFiles(root, public)

	if err != nil {
		return nil, err
	}

	entries := []declaration{}

	for _, path := range files {
		found, err := publicDeclarations(path)

		if err != nil {
			return nil, err
		}

		if err = relative(root, path, found); err != nil {
			return nil, err
		}

		entries = append(entries, found...)
	}

	return ordered(entries), nil
}

// wireInventory 收集并整理标记过的字段，并映射后端中的字面成员名称
func wireInventory(root string) (wireNames, error) {
	files, err := sourceFiles(root, false)

	if err != nil {
		return wireNames{}, err
	}

	names := wireNames{Fields: []declaration{}, Keys: []declaration{}}

	for _, path := range files {
		found, err := wireDeclarations(path)

		if err != nil {
			return wireNames{}, err
		}

		if err = relative(root, path, found.Fields); err != nil {
			return wireNames{}, err
		}

		if err = relative(root, path, found.Keys); err != nil {
			return wireNames{}, err
		}

		names.Fields = append(names.Fields, found.Fields...)
		names.Keys = append(names.Keys, found.Keys...)
	}

	names.Fields, names.Keys = ordered(names.Fields), ordered(names.Keys)
	return names, nil
}

// signature 格式化一个语法节点，不包括源位置和注释
func signature(positions *token.FileSet, node ast.Node) (string, error) {
	if field, ok := node.(*ast.Field); ok {
		kind, err := signature(positions, field.Type)

		if err != nil {
			return "", err
		}

		names := []string{}

		for _, name := range field.Names {
			names = append(names, name.Name)
		}

		return strings.Join([]string{strings.Join(names, ","), kind, field.Tag.Value}, " "), nil
	}

	var output bytes.Buffer

	if err := format.Node(&output, positions, node); err != nil {
		return "", err
	}

	return output.String(), nil
}

// owner 为函数命名，通过接收该函数的类型来限定方法
func owner(positions *token.FileSet, function *ast.FuncDecl) (string, error) {
	if function.Recv == nil || len(function.Recv.List) == 0 {
		return function.Name.Name, nil
	}

	receiver, err := signature(positions, function.Recv.List[0].Type)

	if err != nil {
		return "", err
	}

	return strings.Join([]string{receiver, function.Name.Name}, "."), nil
}

// collector 收集一个源文件的声明，并只保留第一次失败的情况
type collector struct {
	positions *token.FileSet
	entries   []declaration
	err       error
}

// add 将语法节点的签名下的声明进行记录
func (found *collector) add(name string, node ast.Node) {
	text, err := signature(found.positions, node)

	if err != nil && found.err == nil {
		found.err = err
	}

	found.entries = append(found.entries, declaration{Name: name, Signature: text})
}

// publicDeclarations 列出一个库源文件的导出函数、类型和值
func publicDeclarations(path string) ([]declaration, error) {
	positions := token.NewFileSet()
	source, err := parser.ParseFile(positions, path, nil, 0)

	if err != nil || source.Name.Name == "main" {
		return nil, err
	}

	ast.FileExports(source)
	found := &collector{positions: positions}

	for _, item := range source.Decls {
		switch node := item.(type) {
		case *ast.FuncDecl:
			name, err := owner(positions, node)

			if err != nil {
				return nil, err
			}

			found.add(name, node.Type)
		case *ast.GenDecl:
			publicSpecifications(node, found)
		}
	}

	return found.entries, found.err
}

// publicSpecifications 记录一个通用声明的导出类型及其值
func publicSpecifications(node *ast.GenDecl, found *collector) {
	for _, spec := range node.Specs {
		switch value := spec.(type) {
		case *ast.TypeSpec:
			found.add(value.Name.Name, value)
		case *ast.ValueSpec:
			for _, name := range value.Names {
				found.add(name.Name, value)
			}
		}
	}
}

// wireDeclarations 列出标记字段和一个后端源文件的映射字面成员名称
func wireDeclarations(path string) (wireNames, error) {
	positions := token.NewFileSet()
	raw, err := os.ReadFile(path)
	if err != nil {
		return wireNames{}, err
	}
	header, err := parser.ParseFile(positions, path, raw, parser.PackageClauseOnly|parser.ParseComments)
	if err != nil {
		return wireNames{}, err
	}

	// 在收集产品字段之前，排除本地模拟构建
	for _, group := range header.Comments {
		for _, comment := range group.List {
			if comment.Text == "//go:build locallab" {
				return wireNames{}, nil
			}
		}
	}
	source, err := parser.ParseFile(positions, path, raw, 0)
	if err != nil {
		return wireNames{}, err
	}

	// 收集字段和响应成员名称，由它们所声明的所有者负责
	fields, keys := &collector{positions: positions}, &collector{positions: positions}

	for _, item := range source.Decls {
		switch node := item.(type) {
		case *ast.FuncDecl:
			name, err := owner(positions, node)

			if err != nil {
				return wireNames{}, err
			}

			taggedFields(node, name, fields)
			memberNames(node, name, keys)
		case *ast.GenDecl:
			for _, spec := range node.Specs {
				if value, ok := spec.(*ast.TypeSpec); ok {
					taggedFields(value, value.Name.Name, fields)
				}
			}
		}
	}

	if fields.err != nil {
		return wireNames{}, fields.err
	}

	return wireNames{Fields: fields.entries, Keys: distinct(keys.entries)}, nil
}

// taggedFields 记录用于 JSON、YAML 或配置解码的字段及其类型和标签
func taggedFields(root ast.Node, owner string, found *collector) {
	ast.Inspect(root, func(node ast.Node) bool {
		field, ok := node.(*ast.Field)

		if !ok || field.Tag == nil {
			return true
		}

		tag := field.Tag.Value

		if !strings.Contains(tag, "json:") && !strings.Contains(tag, "yaml:") && !strings.Contains(tag, "mapstructure:") {
			return true
		}

		names := []string{}

		for _, name := range field.Names {
			names = append(names, name.Name)
		}

		found.add(strings.Join([]string{owner, strings.Join(names, ",")}, "."), field)
		return true
	})
}

// responseMap 判断一个字面量是否为框架的 JSON 对象类型
func responseMap(literal *ast.CompositeLit) bool {
	selector, ok := literal.Type.(*ast.SelectorExpr)

	if !ok || selector.Sel.Name != "Map" {
		return false
	}

	origin, ok := selector.X.(*ast.Ident)
	return ok && origin.Name == "fiber"
}

// memberNames 记录函数写入的 JSON 对象的成员名称，作为映射字面量
func memberNames(function *ast.FuncDecl, owner string, found *collector) {
	written := map[*ast.CompositeLit]bool{}

	// 当数据直接传递给 JSON 写入器时，才会产生普通映射响应
	ast.Inspect(function, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)

		if !ok || len(call.Args) == 0 {
			return true
		}

		method, isMethod := call.Fun.(*ast.SelectorExpr)
		literal, isLiteral := call.Args[0].(*ast.CompositeLit)

		if isMethod && isLiteral && method.Sel.Name == "JSON" {
			written[literal] = true
		}

		return true
	})

	ast.Inspect(function, func(node ast.Node) bool {
		literal, ok := node.(*ast.CompositeLit)

		if !ok || !(responseMap(literal) || written[literal]) {
			return true
		}

		for _, element := range literal.Elts {
			pair, ok := element.(*ast.KeyValueExpr)

			if !ok {
				continue
			}

			if key, ok := pair.Key.(*ast.BasicLit); ok && key.Kind == token.STRING {
				if name, err := strconv.Unquote(key.Value); err == nil {
					found.entries = append(found.entries, declaration{Name: owner, Signature: name})
				}
			}
		}

		return true
	})
}

// distinct 移除重复声明，因为函数两次声明同一个成员会导致重复声明的情况
func distinct(entries []declaration) []declaration {
	seen := map[declaration]bool{}
	kept := []declaration{}

	for _, entry := range entries {
		if !seen[entry] {
			seen[entry] = true
			kept = append(kept, entry)
		}
	}

	return kept
}
