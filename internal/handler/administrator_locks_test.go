package handler

import (
	"encoding/json"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"go.gh.ink/toolbox/data"
)

// TestAdministratorResourceIndependence 在组件刷新过程中，保持与浏览器和机器无关的变更生效
func TestAdministratorResourceIndependence(t *testing.T) {
	for _, blockedMode := range []string{"browser", "machine"} {
		for _, independentMode := range []string{"browser", "machine"} {
			t.Run(data.StrConcat(blockedMode, "/", independentMode), func(t *testing.T) {
				f := newAdministratorLockFixture(t)
				tx, err := database.E.DB().Begin()

				if err != nil {
					t.Fatal(err)
				}

				defer tx.Rollback()
				var pid int

				if err := tx.QueryRow("SELECT pg_backend_pid()").Scan(&pid); err != nil {
					t.Fatal(err)
				}

				if _, err := tx.Exec(
					"SELECT component_app_id FROM platform_components WHERE platform='wechat' AND component_app_id=$1 FOR UPDATE",
					f.component,
				); err != nil {
					t.Fatal(err)
				}

				blocked := f.start(blockedMode, "POST", data.StrConcat("/mini-programs/", f.connection, "/authorize"), map[string]any{})
				waitReauthenticationLock(t, pid)

				// 独立的操作与等待的请求使用相同的浏览器操作者或机器凭据
				f.await(f.start(independentMode, "PATCH", data.StrConcat("/clients/", f.client), map[string]any{"name": "Changed while component waits"}), 200)
				f.await(f.start(independentMode, "PATCH", data.StrConcat("/users/", f.target), map[string]any{"display_name": "Changed while component waits"}), 200)

				if independentMode == "browser" {
					f.await(f.start("browser", "POST", "/management-credentials", map[string]any{"name": "Independent worker", "expires_in_days": 1}), 201)
				}

				select {
				case <-blocked:
					t.Fatal("provider mutation bypassed the component lock")
				default:
				}

				if err := tx.Commit(); err != nil {
					t.Fatal(err)
				}

				f.await(blocked, 200)
				f.verifyProviderIntent()
			})
		}
	}
}

// TestAdministratorSetLockScope 将普通账号和应用操作排除在会员资格保护之外
func TestAdministratorSetLockScope(t *testing.T) {
	for _, mode := range []string{"browser", "machine"} {
		t.Run(mode, func(t *testing.T) {
			f := newAdministratorLockFixture(t)
			tx, err := database.E.DB().Begin()

			if err != nil {
				t.Fatal(err)
			}

			defer tx.Rollback()
			var pid int

			if err := tx.QueryRow("SELECT pg_backend_pid()").Scan(&pid); err != nil {
				t.Fatal(err)
			}

			if _, err := tx.Exec("SELECT pg_advisory_xact_lock($1)", database.AdministratorSetLockKey); err != nil {
				t.Fatal(err)
			}

			f.await(f.start(mode, "PATCH", data.StrConcat("/clients/", f.client), map[string]any{"name": "Independent update"}), 200)
			f.await(f.start(mode, "PATCH", data.StrConcat("/users/", f.target), map[string]any{"disabled": true}), 200)
			f.await(f.start(mode, "DELETE", data.StrConcat("/users/", f.target), map[string]any{"confirm_uid": f.target}), 200)

			// 实际授予管理员身份时，等待正在执行的成员变更完成
			email := "prospective-admin@example.test"
			target := &model.User{ID: security.UUID(), UID: security.UID(), Email: &email, TOTPSecret: "test-enrolled-factor"}
			f.console.insert(target)
			promotion := f.start("browser", "PATCH", data.StrConcat("/users/", target.UID), map[string]any{"admin": true})
			waitReauthenticationLock(t, pid)

			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}

			f.await(promotion, 200)
		})
	}
}

// TestPlatformConfigurationUsesTransactionConnection 使用单个数据库连接来调用实际提供方
func TestPlatformConfigurationUsesTransactionConnection(t *testing.T) {
	f := newAdministratorLockFixture(t)
	previous := database.E.DB().Stats().MaxOpenConnections
	database.E.SetMaxOpenConns(1)
	defer database.E.SetMaxOpenConns(previous)
	result := f.await(f.start("browser", "POST", data.StrConcat("/mini-programs/", f.connection, "/authorize"), map[string]any{}), 200)
	var body struct {
		Data struct {
			URL string `json:"authorization_url"`
		} `json:"data"`
	}

	if err := json.Unmarshal(result.body, &body); err != nil || body.Data.URL == "" {
		t.Fatal("provider authorisation URL missing", err)
	}

	f.verifyProviderIntent()
}
