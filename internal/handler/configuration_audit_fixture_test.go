package handler

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"go.gh.ink/toolbox/data"
)

// latestConfigurationAudit 读取某个配置资源的已提交审计记录
func latestConfigurationAudit(t *testing.T, event, target string) model.Audit {
	t.Helper()
	var record model.Audit

	if found, err := database.E.Where("event=? AND target=?", event, target).Desc("id").Get(&record); err != nil || !found {
		t.Fatal("configuration audit missing", err)
	}

	return record
}

// requireAuditFields 检查确切的稳定字段名称，并保留审计所有权
func requireAuditFields(t *testing.T, event, target, actor string, expected []string) model.Audit {
	t.Helper()
	record := latestConfigurationAudit(t, event, target)
	raw, err := json.Marshal(record.Details["changed_fields"])
	var fields []string

	if err != nil || json.Unmarshal(raw, &fields) != nil || fields == nil || !reflect.DeepEqual(fields, expected) ||
		!slices.IsSorted(fields) || record.Actor != actor || record.Outcome != "success" || record.RequestID == "" {
		t.Fatal("configuration audit fields or request ownership differ", fields, expected)
	}

	return record
}

// configurationAuditCount 统计一个资源成功的配置变更次数
func configurationAuditCount(t *testing.T, event, target string) int64 {
	t.Helper()
	count, err := database.E.Where("event=? AND target=?", event, target).Count(new(model.Audit))

	if err != nil {
		t.Fatal(err)
	}

	return count
}

// requirePrivateAuditValues 在不打印测试数据的情况下验证持久细节
func requirePrivateAuditValues(t *testing.T, forbidden ...string) {
	t.Helper()
	var records []model.Audit

	if err := database.E.Find(&records); err != nil {
		t.Fatal(err)
	}

	for _, record := range records {
		raw, err := json.Marshal(record.Details)

		if err != nil {
			t.Fatal(err)
		}

		for _, value := range forbidden {
			encoded, _ := json.Marshal(value)
			if value != "" && (strings.Contains(string(raw), value) || strings.Contains(string(raw), string(encoded))) {
				t.Fatal("audit details retained a private configuration value")
			}
		}
	}
}

// requireOwnedMiniAudit 验证嵌套的凭据创建记录仅包含其字段名称
func requireOwnedMiniAudit(t *testing.T, clientID string, credentials map[string]any) {
	t.Helper()
	record := latestConfigurationAudit(t, "admin.client_created", clientID)
	fields, _ := record.Details["changed_fields"].([]any)
	if !slices.Contains(fields, any("mini_program")) {
		t.Fatal("owned application credentials were missing from the creation audit")
	}
	for _, name := range []string{"app_secret", "private_key"} {
		value, _ := credentials[name].(string)
		requirePrivateAuditValues(t, value)
	}
}

// rejectConfigurationAudit 安装一个本地触发器，用于事务回滚验证
func rejectConfigurationAudit(t *testing.T, event string) {
	t.Helper()
	statement := "CREATE FUNCTION reject_configuration_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'isolated audit rejection'; END $$"

	if _, err := database.E.Exec(statement); err != nil {
		t.Fatal(err)
	}

	statement = data.StrConcat(
		"CREATE TRIGGER reject_configuration_audit BEFORE INSERT ON audits FOR EACH ROW ", "WHEN (NEW.event='",
		event, "') EXECUTE FUNCTION reject_configuration_audit()",
	)

	if _, err := database.E.Exec(statement); err != nil {
		t.Fatal(err)
	}
}
