package admin

import (
	"bytes"
	stdjson "encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"
	"unicode/utf8"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"go.gh.ink/json/v2"
)

// decodeConfiguration 校验请求的字段名和类型，再将提供的字段写入目标配置
func decodeConfiguration(raw []byte, target any) error {
	// 先确认请求是 UTF-8 编码的 JSON 对象，保留各字段原文供后续定位错误
	var fields map[string]stdjson.RawMessage

	if !utf8.Valid(raw) || json.Unmarshal(raw, &fields, stdjson.DefaultOptionsV1()) != nil || fields == nil {
		return apperrors.WithField(apperrors.ErrFieldJSON, "request")
	}

	// 按目标类型校验整棵字段树，通过后再把补丁合并到已有配置
	if err := configurationShape(raw, reflect.TypeOf(target).Elem(), ""); err != nil {
		return err
	}

	if err := json.Unmarshal(raw, target, stdjson.DefaultOptionsV1()); err != nil {
		return apperrors.WithField(apperrors.ErrFieldType, "request")
	}

	return nil
}

// configurationShape 验证嵌套静态字段，避免将任意映射键复制到错误路径中
func configurationShape(raw stdjson.RawMessage, schema reflect.Type, field string) error {
	for schema.Kind() == reflect.Pointer {
		schema = schema.Elem()
	}

	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil
	}

	// 用临时值检查标量和切片的类型，保留目标配置中的原值
	if schema.Kind() != reflect.Struct && schema.Kind() != reflect.Map {
		if json.Unmarshal(raw, reflect.New(schema).Interface(), stdjson.DefaultOptionsV1()) != nil {
			return apperrors.WithField(apperrors.ErrFieldType, configurationField(field))
		}

		return nil
	}

	var fields map[string]stdjson.RawMessage

	if json.Unmarshal(raw, &fields, stdjson.DefaultOptionsV1()) != nil || fields == nil {
		return apperrors.WithField(apperrors.ErrFieldType, configurationField(field))
	}

	if schema.Kind() == reflect.Struct {
		return configurationObject(fields, schema, field)
	}

	// 按键名排序后校验映射的值，错误路径只包含配置中声明的字段名
	for _, key := range slices.Sorted(maps.Keys(fields)) {
		if err := configurationShape(fields[key], schema.Elem(), field); err != nil {
			return err
		}
	}

	return nil
}

// configurationObject 按照数据库模式顺序检查声明的 JSON 属性，并拒绝未知的属性名称
func configurationObject(fields map[string]stdjson.RawMessage, schema reflect.Type, parent string) error {
	// 从导出字段的 JSON 标签中取得请求可以使用的名称
	known := map[string]bool{}

	for entry := range schema.Fields() {
		name, _, _ := strings.Cut(entry.Tag.Get("json"), ",")

		if entry.PkgPath == "" && name != "" && name != "-" {
			known[name] = true
		}
	}

	for name := range fields {
		if !known[name] {
			return apperrors.WithField(apperrors.ErrFieldUnknown, configurationField(parent))
		}
	}

	// 按结构体的声明顺序检查已提交的字段，嵌套错误会带上完整字段路径
	for entry := range schema.Fields() {
		name, _, _ := strings.Cut(entry.Tag.Get("json"), ",")
		value, present := fields[name]

		if !present || !known[name] {
			continue
		}

		field := name

		if parent != "" {
			field = strings.Join([]string{parent, name}, ".")
		}

		if err := configurationShape(value, entry.Type, field); err != nil {
			return err
		}
	}

	return nil
}

// configurationField 当类型错误没有声明字段路径时，选择表单体
func configurationField(field string) string {
	if field == "" {
		return "request"
	}

	return field
}
