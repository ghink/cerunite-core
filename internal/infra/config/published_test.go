package config

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strings"
	"testing"

	"go.gh.ink/toolbox/data"
)

// publishedKey 描述了用于操作员和发布审查的一个配置键
type publishedKey struct {
	// Key 在配置文件中保存设置的路径
	Key string `json:"key"`
	// Type 命名设置所接受的值
	Type string `json:"type"`
	// Default 当设置不存在时，或加载器提供无值时，使用该值
	Default *string `json:"default,omitempty"`
	// Environment 指定一个变量来覆盖设置，如果只有文件设置了该变量则不进行设置
	Environment string `json:"environment,omitempty"`
}

// publishedConfiguration 描述了部署可能提供的设置
type publishedConfiguration struct {
	// EnvironmentPrefix 保留每个覆盖的环境变量前缀
	EnvironmentPrefix string `json:"environment_prefix"`
	// Keys 按路径顺序列出设置
	Keys []publishedKey `json:"keys"`
}

// settingType 将值命名为配置字段所接受的属性
func settingType(field reflect.Type) string {
	switch field.Kind() {
	case reflect.Slice:
		return data.StrConcat("list of ", settingType(field.Elem()))
	case reflect.Bool:
		return "boolean"
	case reflect.Int:
		return "integer"
	default:
		return field.Kind().String()
	}
}

// settingKeys 列出配置结构解码后的每个设置的路径和类型
func settingKeys(structure reflect.Type, prefix string) []publishedKey {
	keys := []publishedKey{}

	for field := range structure.Fields() {
		path := data.StrConcat(prefix, field.Tag.Get("mapstructure"))

		if field.Type.Kind() == reflect.Struct {
			keys = append(keys, settingKeys(field.Type, data.StrConcat(path, "."))...)
			continue
		}

		keys = append(keys, publishedKey{Key: path, Type: settingType(field.Type)})
	}

	return keys
}

// describeConfiguration 渲染设置、默认值和环境覆盖，由加载器应用
func describeConfiguration(t *testing.T) []byte {
	t.Helper()
	flags := Flags()
	loader := configurationLoader(flags)
	prefix := loader.GetEnvPrefix()
	described := publishedConfiguration{EnvironmentPrefix: prefix, Keys: settingKeys(reflect.TypeFor[Config](), "")}

	for index, key := range described.Keys {
		name := strings.NewReplacer(".", "-", "_", "-").Replace(key.Key)
		flag := flags.Lookup(name)
		if flag == nil || settingKey(flag.Name) != key.Key {
			t.Fatalf("missing command option for %s", key.Key)
		}
		if flag.DefValue != "" && flag.DefValue != "[]" {
			described.Keys[index].Default = &flag.DefValue
		}
		described.Keys[index].Environment = data.StrConcat(prefix, "_", strings.ToUpper(strings.ReplaceAll(key.Key, ".", "_")))
	}

	sort.Slice(described.Keys, func(i, j int) bool { return described.Keys[i].Key < described.Keys[j].Key })
	raw, err := json.MarshalIndent(described, "", "  ")

	if err != nil {
		t.Fatal(err)
	}

	return append(raw, '\n')
}

// TestPublishedConfigurationMatchesTheLoader 验证 contracts/configuration.json 文件中的设置、默认值和覆盖项是否与加载器完全匹配
func TestPublishedConfigurationMatchesTheLoader(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	path := filepath.Join(filepath.Dir(file), "..", "..", "..", "contracts", "configuration.json")
	current := describeConfiguration(t)

	if os.Getenv("CERUNITE_UPDATE_CONFIGURATION") == "1" {
		if err := os.WriteFile(path, current, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	published, err := os.ReadFile(path)

	if err != nil || !bytes.Equal(published, current) {
		t.Fatal("contracts/configuration.json is outdated; review the change and run this test with CERUNITE_UPDATE_CONFIGURATION=1", err)
	}
}

// TestLoaderNamesOnlyDecodedSettings 验证已注册的选项是否与解码后的配置字段相匹配
func TestLoaderNamesOnlyDecodedSettings(t *testing.T) {
	var described publishedConfiguration
	if err := json.Unmarshal(describeConfiguration(t), &described); err != nil {
		t.Fatal(err)
	}

	var keys []string
	for _, key := range described.Keys {
		keys = append(keys, key.Key)
	}
	bound := configurationLoader(Flags()).AllKeys()
	slices.Sort(bound)
	if !slices.Equal(keys, bound) || described.EnvironmentPrefix != "CERUNITE" {
		t.Fatalf("configuration keys %v differ from bound options %v under prefix %q", keys, bound, described.EnvironmentPrefix)
	}
}
