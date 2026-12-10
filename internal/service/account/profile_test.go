package account

import (
	"context"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httpfault"
	"go.gh.ink/toolbox/data"
)

// TestProfilePreservesConcurrentFields 验证部分更新是否保留了较新的、无关的个人资料字段
func TestProfilePreservesConcurrentFields(t *testing.T) {
	for _, tc := range []struct{ name, body, changed string }{
		{"avatar", `{"avatar_url":""}`, "avatar_url"},
		{"display name", `{"display_name":"Requested name"}`, "display_name"},
		{"profile", `{"profile":{"locale":"zh-CN"}}`, "profile"},
		{"empty patch", `{}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			updates := 0

			// 在请求仍携带之前账号状态的情况下，模拟更新的存储个人资料
			current := map[string]driver.Value{
				"id":           "00000000-0000-0000-0000-000000000001",
				"uid":          "cu-review",
				"display_name": "Concurrent name",
				"profile":      `{"locale":"en"}`,
				"avatar_url":   "https://example.test/current.png",
			}

			engine := testutil.SQLEngine(t, testutil.SQLFixture{
				Query: func(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
					if strings.HasPrefix(query, "INSERT INTO audits") {
						if tc.changed == "" {
							t.Error("empty patch wrote an audit")
						}
						return testutil.SQLRows([]string{"id", "created_at"}, []driver.Value{int64(1), time.Now()}), nil
					}

					if strings.Contains(query, "security_notice_events") {
						return testutil.SQLRows([]string{"settings", "email", "phone", "locale", "zone"}), nil
					}
					if strings.Contains(query, "users") {
						fields := []string{"id", "uid", "display_name", "profile", "avatar_url"}
						row := make([]driver.Value, len(fields))

						for i, key := range fields {
							row[i] = current[key]
						}

						return testutil.SQLRows(fields, row), nil
					}

					return testutil.SQLRows([]string{"id"}, []driver.Value{int64(1)}), nil
				},
				Exec: func(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
					if strings.HasPrefix(query, `UPDATE "media_assets" SET `) || strings.HasPrefix(query, "INSERT INTO delivery_jobs") {
						return driver.RowsAffected(1), nil
					}
					if !strings.HasPrefix(query, `UPDATE "users" SET `) {
						t.Errorf("unexpected update: %s", query)
						return nil, driver.ErrSkip
					}
					updates++

					assignments := strings.Split(strings.Split(strings.TrimPrefix(query, `UPDATE "users" SET `), " WHERE ")[0], ",")

					for i, assignment := range assignments {
						field := strings.Trim(strings.TrimSpace(strings.Split(assignment, "=")[0]), `"`)

						if field != tc.changed && field != "updated_at" {
							t.Errorf("partial request overwrites %s", field)
						}

						current[field] = args[i].Value
					}

					return driver.RowsAffected(1), nil
				},
			})
			stale := &model.User{ID: current["id"].(string), UID: current["uid"].(string), DisplayName: "Old name", Profile: map[string]any{"locale": "old"}}
			session := &model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPassword}, ID: "session", UserID: stale.ID, AuthTime: time.Now()}
			var input ProfileInput
			if err := json.Unmarshal([]byte(tc.body), &input); err != nil {
				t.Fatal(err)
			}
			result, loginRequired, err := UpdateProfile(t.Context(), engine, Authority{Session: session, User: stale}, input, "")
			if err != nil || loginRequired {
				t.Fatal("profile update failed or unexpectedly required a login", err)
			}
			if tc.changed == "" && updates != 0 {
				t.Fatal("empty patch updated the account")
			}
			if tc.changed != "" && updates != 1 {
				t.Fatalf("expected one profile update for %s, got %d", tc.changed, updates)
			}

			if result.DisplayName != current["display_name"] || result.AvatarURL != current["avatar_url"] {
				t.Fatal("response omitted concurrent profile changes")
			}

			if tc.changed != "profile" && result.Profile["locale"] != "en" {
				t.Fatal("response retained stale profile")
			}
		})
	}
}

// TestLocalProfileAvatar 强制要求实例来源和媒体资源路径准确无误
func TestLocalProfileAvatar(t *testing.T) {
	const origin = "https://api.example.test"
	const uid = "account12345"
	for _, test := range []struct {
		value string
		valid bool
	}{
		{data.StrConcat(origin, "/media/avatars/", uid), true},
		{data.StrConcat(origin, "/media/avatars/", uid, "?external=1"), false},
		{data.StrConcat(origin, "/media/avatars/", uid, "#external"), false},
		{data.StrConcat(origin, "/media/avatars/../", uid), false},
		{data.StrConcat(origin, ".external.test/media/avatars/", uid), false},
		{data.StrConcat("https://api.example.test@external.test/media/avatars/", uid), false},
		{data.StrConcat("https://external.test/media/avatars/", uid), false},
	} {
		if actual := localProfileAvatar(test.value, origin); actual != test.valid {
			t.Errorf("localProfileAvatar(%q) = %v, want %v", test.value, actual, test.valid)
		}
	}
}

// TestProfileLockFailurePreservesCause 验证无法使用的存储不会过期
func TestProfileLockFailurePreservesCause(t *testing.T) {
	upstream := &pq.Error{Code: "08006", Message: "private database diagnostics"}
	engine := testutil.SQLEngine(t, testutil.SQLFixture{Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) { return nil, upstream }})
	a := Authority{Session: &model.Session{ID: "session"}, User: &model.User{ID: "user"}}
	name := "Updated"
	_, _, captured := UpdateProfile(t.Context(), engine, a, ProfileInput{DisplayName: &name}, "")
	if captured == nil {
		t.Fatal("profile update succeeded without storage")
	}
	status, message, _ := httpfault.Classify(captured)
	if status != 503 || message != apperrors.ErrDatabaseUnavailable.Error() {
		t.Fatal("database failure changed public classification")
	}
	var typed *pq.Error
	if !errors.Is(captured, upstream) || !errors.Is(captured, apperrors.ErrDatabaseUnavailable) || !errors.As(captured, &typed) {
		t.Fatal("profile lock lost the original error chain")
	}
}
