package admin

import (
	"bytes"
	stdjson "encoding/json"
	"reflect"
	"slices"
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"go.gh.ink/json/v2"
)

// configurationSnapshot 仅保留内存中的审计比较所需的独立字段值
type configurationSnapshot map[string]stdjson.RawMessage

// snapshotConfiguration 复制类型化的配置或基于模式生成的字段映射
func snapshotConfiguration(value any) (configurationSnapshot, error) {
	if value == nil {
		return nil, nil
	}

	// v1 编码固定映射键的顺序，并区分 null 和空集合，后面可以逐字段比较字节
	raw, err := json.Marshal(value, stdjson.DefaultOptionsV1())

	if err != nil {
		return nil, apperrors.WithContext(apperrors.WithCause(apperrors.ErrAuditPersistence, err), "audit.configuration.encode")
	}

	// 按顶层字段保留编码结果，嵌套数字也能保留原有精度
	var snapshot configurationSnapshot

	if err := json.Unmarshal(raw, &snapshot, stdjson.DefaultOptionsV1()); err != nil {
		return nil, apperrors.WithContext(apperrors.WithCause(apperrors.ErrAuditPersistence, err), "audit.configuration.decode")
	}

	return snapshot, nil
}

// changedConfigurationFields 返回排序后的字段名，但不保留其值
func changedConfigurationFields(before, after configurationSnapshot) []string {
	names := make([]string, 0, len(before)+len(after))

	// 从旧快照找出被删除或被修改的字段，再从新快照补上新增字段
	for name, value := range before {
		if !bytes.Equal(value, after[name]) {
			names = append(names, name)
		}
	}

	for name := range after {
		if _, exists := before[name]; !exists {
			names = append(names, name)
		}
	}

	slices.Sort(names)
	return names
}

// setAuditChanges 将字段名称与现有的操作者凭据上下文合并
func setAuditChanges(record *model.Audit, fields []string) {
	if record.Details == nil {
		record.Details = map[string]any{}
	}

	record.Details["changed_fields"] = append([]string{}, fields...)
}

// applicationAuditSnapshot 仅从存储的客户端中选择应用注册模式
func applicationAuditSnapshot(client *model.Client) (configurationSnapshot, error) {
	if client == nil {
		return nil, nil
	}

	snapshot, err := snapshotConfiguration(client)

	if err != nil {
		return nil, err
	}

	// 只选取应用注册接口公开的字段，内部凭据和存储字段不会进入变更清单
	result := configurationSnapshot{}
	schema := reflect.TypeFor[ApplicationInput]()

	for field := range schema.Fields() {
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")

		if value, exists := snapshot[name]; exists {
			result[name] = value
		}
	}

	return result, nil
}

// applicationChanges 比较可编辑的注册字段，供修订号和审计共用
func applicationChanges(before, after *model.Client) ([]string, error) {
	// 保存变更前的可比较字段，稍后与写入结果对照
	old, err := applicationAuditSnapshot(before)

	if err != nil {
		return nil, err
	}

	current, err := applicationAuditSnapshot(after)

	if err != nil {
		return nil, err
	}

	return changedConfigurationFields(old, current), nil
}
