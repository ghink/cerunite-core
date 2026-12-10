package handler

import (
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
)

// catalogueEntries 读取一种语言的审计事件目录，并根据事件名称对条目进行索引
func catalogueEntries(t *testing.T, actor *adminUserFixture, locale string) (map[string]map[string]any, []any) {
	t.Helper()
	actor.locale = locale
	groups, _ := actor.call("GET", "/audit/events", nil, 200)["groups"].([]any)
	entries := map[string]map[string]any{}

	for _, raw := range groups {
		group, _ := raw.(map[string]any)
		events, _ := group["events"].([]any)
		if group["id"] == "" || group["label"] == "" || len(events) == 0 {
			t.Fatal("catalogue group lacks an identifier, a heading or events", group)
		}
		for _, item := range events {
			entry, _ := item.(map[string]any)
			name, _ := entry["event"].(string)
			if _, repeated := entries[name]; repeated || name == "" {
				t.Fatal("catalogue repeats or omits an event name", entry)
			}
			entries[name] = entry
		}
	}
	return entries, groups
}

// TestAuditEventCatalogueNamesRecordedEventsInTheInterfaceLanguage 检查用于构建审计过滤器的目录
func TestAuditEventCatalogueNamesRecordedEventsInTheInterfaceLanguage(t *testing.T) {
	base := newBoundaryFixture(t)
	actor := newAdminUserFixture(t, base.app)
	chinese, groups := catalogueEntries(t, actor, "zh-CN")
	english, _ := catalogueEntries(t, actor, "en-GB")

	// 该目录是完整的注册表，按顺序排列
	registered := 0
	for index, group := range auditevent.Groups() {
		listed, _ := groups[index].(map[string]any)
		if listed["id"] != group.ID {
			t.Fatal("catalogue groups are not in registry order", listed["id"], group.ID)
		}
		for _, event := range group.Events {
			registered++
			entry := chinese[event.Name]
			if entry["target"] != string(event.Target) || entry["failure_only"] != event.FailureOnly {
				t.Fatal("catalogue entry differs from the registry", event.Name, entry)
			}
		}
	}
	if registered != len(chinese) || len(chinese) != len(english) {
		t.Fatal("catalogue size differs from the registry", registered, len(chinese), len(english))
	}

	// 每种语言都用名称来命名事件，但没有提供标识符
	if chinese["auth.login"]["label"] != "登录" || english["auth.login"]["label"] != "Signed in" {
		t.Fatal("sign-in is not named in both languages", chinese["auth.login"], english["auth.login"])
	}
	if chinese["admin.client_created"]["target"] != "application" || english["oidc.rejected"]["failure_only"] != true {
		t.Fatal("target kind or refusal marker is missing")
	}

	// 修正后的部分不被视为单个记录的标识符
	actor.call("GET", "/audit/0", nil, 404)
	actor.call("GET", "/audit/unknown", nil, 404)
}
