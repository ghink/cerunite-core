//go:build !locallab

package main

// cspell:ignore pflag

import (
	"encoding/json"
	"maps"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"go.gh.ink/toolbox/data"
)

// TestPublishedCommandLineMatchesRegistration 核对发布构建注册的命令和选项
func TestPublishedCommandLineMatchesRegistration(t *testing.T) {
	root := newRootCommand()
	root.InitDefaultHelpCmd()
	root.InitDefaultCompletionCmd()
	registered := map[string]string{}
	collectCommand(root, "", registered)

	const path = "contracts/command-line.json"
	if os.Getenv("CERUNITE_UPDATE_COMMAND_LINE") == "1" {
		data, err := json.MarshalIndent(registered, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var published map[string]string
	if err := json.Unmarshal(raw, &published); err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(registered, published) {
		t.Fatalf("published command line differs from registration: %v", registered)
	}
}

// collectCommand 记录每个可见的命令以及它在自己的作用域中声明的标志
func collectCommand(cmd *cobra.Command, path string, entries map[string]string) {
	prefix := "option "
	if path != "" {
		prefix = data.StrConcat(prefix, path, " ")
		if action, ok := strings.CutPrefix(path, "admin "); ok {
			entries[data.StrConcat("administrator action ", action)] = "accepted"
		} else {
			entries[data.StrConcat("command ", path)] = "accepted"
		}
	}

	cmd.InitDefaultHelpFlag()
	cmd.InitDefaultVersionFlag()
	cmd.NonInheritedFlags().VisitAll(func(flag *pflag.Flag) {
		if flag.Hidden || path != "" && flag.Name == "help" {
			return
		}

		value := flag.DefValue
		if flag.Value.Type() == "string" {
			value = strconv.Quote(value)
		}
		description := data.StrConcat(flag.Value.Type(), ", default ", value)
		entries[data.StrConcat(prefix, "--", flag.Name)] = description
		if flag.Shorthand != "" {
			entries[data.StrConcat(prefix, "-", flag.Shorthand)] = description
		}
	})

	for _, child := range cmd.Commands() {
		if !child.Hidden {
			collectCommand(child, strings.TrimSpace(data.StrConcat(path, " ", child.Name())), entries)
		}
	}
}
