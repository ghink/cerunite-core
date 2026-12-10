package handler

import (
	"html"
	"regexp"
	"testing"
)

var stateField = regexp.MustCompile(`name="state" value="([^"]*)"`)

// assertFormPostState 验证 HTML 表单解码后的确切不透明状态
func assertFormPostState(t *testing.T, body []byte, want string) {
	t.Helper()
	match := stateField.FindSubmatch(body)
	if len(match) != 2 || html.UnescapeString(string(match[1])) != want {
		t.Fatal("form post state changed")
	}
}
