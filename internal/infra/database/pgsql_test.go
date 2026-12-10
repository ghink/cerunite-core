package database

import (
	"errors"
	"net/url"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"github.com/lib/pq"
)

// TestConnectorFailurePreservesCause 在安全公共错误背后保留驱动诊断
func TestConnectorFailurePreservesCause(t *testing.T) {
	_, err := Open("postgres://localhost/private-database/%zz")
	var cause *url.Error
	if !errors.Is(err, apperrors.ErrDatabaseFailure) || !errors.As(err, &cause) || strings.Contains(err.Error(), "private-database") {
		t.Fatal("connector failure lost its safe classification or typed cause")
	}
}

// TestConnectionFieldsReachDriver 检查保留字符、IPv6 地址以及会话边界，通过实际的驱动程序解析器进行处理
func TestConnectionFieldsReachDriver(t *testing.T) {
	settings := config.DatabaseConfig{
		Host: "2001:db8::1", Port: 6432, Name: "tenant /%?#", User: "app @:%/",
		Password: `pa@ss:/?#%+$ '\`, SSLMode: "verify-full", SSLRootCert: "/etc/db certs/root #1.pem",
	}
	parsed, err := pq.NewConfig(dataSource(settings))
	if err != nil {
		t.Fatal("driver rejected the generated connection")
	}
	if parsed.Host != settings.Host || int(parsed.Port) != settings.Port || parsed.Database != settings.Name ||
		parsed.User != settings.User || parsed.Password != settings.Password {
		t.Fatal("driver received different connection fields")
	}

	if string(parsed.SSLMode) != settings.SSLMode || parsed.SSLRootCert != settings.SSLRootCert {
		t.Fatal("driver received different TLS settings")
	}
	if parsed.Runtime["timezone"] != "UTC" || parsed.Runtime["statement_timeout"] != "25000" ||
		parsed.Runtime["lock_timeout"] != "10000" || parsed.Runtime["idle_in_transaction_session_timeout"] != "60000" {
		t.Fatal("driver received different session settings")
	}
}
