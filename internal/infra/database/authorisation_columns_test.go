package database_test

import (
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
)

// TestAuthorisationColumns 验证授权字段、初始版本和平台协议状态能够按原值读取
func TestAuthorisationColumns(t *testing.T) {
	engine, _ := migrationDatabase(t)
	if err := database.Migrate(engine); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Exec("INSERT INTO oidc_clients(id,name,kind,allow_device_authorisation) VALUES ('app','Fixture','public',true)"); err != nil {
		t.Fatal(err)
	}
	const connection = `INSERT INTO platform_connections(id,platform,component_app_id,client_id,name,app_id,status,sealed_credentials,authorised_at)
 VALUES ('connection','wechat','platform','app','Fixture','customer','authorized','sealed','2026-01-01 12:00:00+00')`
	if _, err := engine.Exec(connection); err != nil {
		t.Fatal(err)
	}

	row := engine.DB().QueryRow(`SELECT c.allow_device_authorisation, c.device_version,
 p.authorised_at, p.status
 FROM oidc_clients c JOIN platform_connections p ON p.client_id=c.id WHERE c.id='app'`)
	var allowed bool
	var version int
	var authorised time.Time
	var status string
	expected := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	if err := row.Scan(&allowed, &version, &authorised, &status); err != nil ||
		!allowed || version != 1 || !authorised.Equal(expected) || status != "authorized" {
		t.Fatal("stored authorisation fields do not match the grant policy", err)
	}

}
