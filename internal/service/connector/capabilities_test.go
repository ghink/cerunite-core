package connector_test

import (
	"context"
	"database/sql/driver"
	"errors"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"github.com/lib/pq"
	"go.gh.ink/toolbox/data"
)

// TestCapabilityReadFailuresPreserveCauses 检查可用性失败，保留稳定且类型化的原因
func TestCapabilityReadFailuresPreserveCauses(t *testing.T) {
	previous := database.E
	defer func() { database.E = previous }()
	cause := &pq.Error{Code: "08006", Message: "private database diagnostics"}
	database.E = testutil.SQLEngine(t, testutil.SQLFixture{Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
		return nil, cause
	}})
	checks := []func() error{
		func() error { _, err := connector.PublicCapabilities(context.Background(), ""); return err },
		func() error { _, err := connector.Enabled(context.Background(), "avatar"); return err },
		func() error {
			_, err := connector.DeliveryAvailable(context.Background(), "email", "login", "")
			return err
		},
	}

	for _, check := range checks {
		err := check()
		var typed *pq.Error
		var operation *apperrors.ContextError
		if !errors.Is(err, cause) || !errors.Is(err, apperrors.ErrConnectorsUnavailable) || !errors.As(err, &typed) || typed != cause || !errors.As(err, &operation) {
			t.Fatal("capability read lost its cause or context", err)
		}
		if err.Error() != apperrors.ErrConnectorsUnavailable.Error() {
			t.Fatal("private diagnostics exposed")
		}
	}
}

// TestPublicCapabilitiesSharesOneRead 验证所有公共标志是否来自同一个结果
func TestPublicCapabilitiesSharesOneRead(t *testing.T) {
	previous := database.E
	defer func() { database.E = previous }()
	queries := 0
	database.E = testutil.SQLEngine(t, testutil.SQLFixture{Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
		queries++
		return testutil.SQLRows([]string{"instance", "application", "senders", "available"},
			[]driver.Value{[]byte(`{"email":{"login":"mail"}}`), nil,
				[]byte(`{"email":["mail"]}`), []byte(`[{"capability":"avatar"},
					{"capability":"captcha","kind":"turnstile","configuration":{"site_key":"public"}}]`)},
		), nil
	}})
	result, err := connector.PublicCapabilities(context.Background(), "application")
	if err != nil || queries != 1 || !result.MessageDelivery["email"]["login"] ||
		result.MessageDelivery["sms"]["login"] || !result.AvatarUploadEnabled ||
		result.Captcha == nil || result.Captcha.Provider != "turnstile" || result.Captcha.PublicKey != "public" {
		t.Fatal("public capabilities were inconsistent", err)
	}
}

// TestPublicCapabilitiesRouting 检查 PostgreSQL 中缺失的绑定和禁用的应用发送方
func TestPublicCapabilitiesRouting(t *testing.T) {
	engine := testutil.PostgreSQL(t)
	previous := database.E
	database.E = engine
	defer func() { database.E = previous }()
	result, err := connector.PublicCapabilities(context.Background(), "")
	if err != nil || result.MessageDelivery["email"]["login"] || result.AvatarUploadEnabled || result.Captcha != nil {
		t.Fatal("unconfigured integrations appeared available", err)
	}
	first, second, application := security.UID(), security.UID(), data.StrConcat("cu_", security.UID())

	// 启用和禁用连接器以及应用路由覆盖
	if _, err := engine.Exec(data.StrConcat(
		"INSERT INTO connectors(id,kind,capability,name,configuration,sealed_secrets,enabled) ",
		"VALUES(?,'smtp','email','Sender','{}','',true),(?,'smtp','email','Disabled sender','{}','',false)",
	), first, second); err != nil {
		t.Fatal(err)
	}

	// 新启用的邮件连接器同时提供登录和联系方式验证，密码重置仍需配置
	auto, err := connector.PublicCapabilities(t.Context(), "")
	id, resolveErr := connector.DeliveryID(t.Context(), "email", "login", "")
	if err != nil || resolveErr != nil || id != first || !auto.MessageDelivery["email"]["login"] ||
		!auto.MessageDelivery["email"]["contact"] || auto.MessageDelivery["email"]["reset"] {
		t.Fatal("single sender availability disagreed", err, resolveErr)
	}

	if _, err := engine.Exec(data.StrConcat(
		"INSERT INTO instance_settings(key,value) ",
		"VALUES('identity',jsonb_build_object('message_routes',jsonb_build_object('email',jsonb_build_object('login',?::text))))",
	), first); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Exec(data.StrConcat(
		"INSERT INTO oidc_clients(id,name,kind,messaging) ",
		"VALUES(?,'Snapshot application','public',jsonb_build_object('routes',jsonb_build_object('email',jsonb_build_object('default',?::text))))",
	),
		application, second); err != nil {
		t.Fatal(err)
	}

	instance, err := connector.PublicCapabilities(context.Background(), "")
	if err != nil || !instance.MessageDelivery["email"]["login"] || instance.MessageDelivery["email"]["reset"] {
		t.Fatal("purpose binding did not produce expected availability", err)
	}
	app, err := connector.PublicCapabilities(context.Background(), application)

	if err != nil || app.MessageDelivery["email"]["login"] {
		t.Fatal("disabled application sender fell back to instance sender", err)
	}
	if _, err := engine.Exec("UPDATE connectors SET enabled=true WHERE id=?", second); err != nil {
		t.Fatal(err)
	}
	app, err = connector.PublicCapabilities(context.Background(), application)
	if err != nil || !app.MessageDelivery["email"]["login"] || !app.MessageDelivery["email"]["reset"] {
		t.Fatal("enabled application default was not inherited", err)
	}
}
