package notify

import (
	"context"
	"database/sql/driver"
	"errors"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"net/http"
	"net/http/httptest"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"github.com/lib/pq"
)

// connectorLookup 在测试数据库中用指定函数响应每次连接器查询
func connectorLookup(t *testing.T, answer func() (driver.Rows, error)) {
	t.Helper()
	previous := database.E
	t.Cleanup(func() { database.E = previous })
	database.E = testutil.SQLEngine(t, testutil.SQLFixture{
		Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) { return answer() },
	})
}

// TestSMSConnectorStorageFailureStaysRetryable 检查失败的发送方查找会保留其原因，且尚未最终确定
func TestSMSConnectorStorageFailureStaysRetryable(t *testing.T) {
	cause := &pq.Error{Code: "08006", Message: "private connection detail"}
	connectorLookup(t, func() (driver.Rows, error) { return nil, cause })
	message := cloudMessage()

	for _, pinned := range []string{"abc123def456", ""} {
		message.ConnectorID = pinned
		status, err := SendSMS(context.Background(), message)
		var storage *pq.Error
		if status != 0 || !errors.Is(err, apperrors.ErrConnectorsUnavailable) || !errors.As(err, &storage) || storage != cause {
			t.Fatalf("sender lookup failure lost its classification or cause: %v", err)
		}
		if errors.Is(err, apperrors.ErrSMSNotRetryable) {
			t.Fatal("a storage failure marked the message as not retryable")
		}
		if detail := apperrors.Describe(err); len(detail.Operations) == 0 || detail.Operations[0] != "sms.connector" {
			t.Fatal("sender lookup failure lost its operation", detail)
		}
	}
}

// TestSMSWithoutAnAvailableSenderIsNotRetryable 验证一个缺失或失效的发送方仍然是一个最终结果
func TestSMSWithoutAnAvailableSenderIsNotRetryable(t *testing.T) {
	columns := []string{"id", "kind", "capability", "enabled"}
	absent := func() (driver.Rows, error) { return testutil.SQLRows(columns), nil }
	disabled := func() (driver.Rows, error) {
		return testutil.SQLRows(columns, []driver.Value{"abc123def456", "sms", "sms", false}), nil
	}
	message := cloudMessage()
	message.ConnectorID = "abc123def456"

	for name, answer := range map[string]func() (driver.Rows, error){"absent": absent, "disabled": disabled} {
		connectorLookup(t, answer)
		_, err := SendSMS(context.Background(), message)
		if !errors.Is(err, apperrors.ErrSMSNotRetryable) {
			t.Fatalf("%s sender was left for another attempt: %v", name, err)
		}
		if !errors.Is(err, apperrors.ErrConnectorNotFound) && !errors.Is(err, apperrors.ErrConnectorNotConfigured) {
			t.Fatalf("%s sender lost the reason for the final outcome: %v", name, err)
		}
	}
}

// TestMailSenderLookupSeparatesStorageFailureFromAbsence 仅检查未配置的发送方是否被报告为未配置状态
func TestMailSenderLookupSeparatesStorageFailureFromAbsence(t *testing.T) {
	cause := &pq.Error{Code: "08006", Message: "private connection detail"}
	connectorLookup(t, func() (driver.Rows, error) { return nil, cause })
	err := SendEmailFor(context.Background(), "abc123def456", "person@example.test", Email{Subject: "Subject", Text: "Body"})
	var storage *pq.Error
	if !errors.Is(err, apperrors.ErrConnectorsUnavailable) || !errors.As(err, &storage) || errors.Is(err, apperrors.ErrMailNotConfigured) {
		t.Fatalf("storage failure was reported as an unconfigured sender: %v", err)
	}

	connectorLookup(t, func() (driver.Rows, error) { return testutil.SQLRows([]string{"id"}), nil })
	err = SendEmailFor(context.Background(), "abc123def456", "person@example.test", Email{Subject: "Subject", Text: "Body"})
	if !errors.Is(err, apperrors.ErrMailNotConfigured) || !errors.Is(err, apperrors.ErrConnectorNotFound) {
		t.Fatalf("absent sender was not reported as not configured: %v", err)
	}
}

// TestUnsignedSMSAuthentication 检查可选认证头原样发送，未配置签名时不会附带签名头
func TestUnsignedSMSAuthentication(t *testing.T) {
	loadMailConfig(t, true)
	for _, header := range []string{"", "Basic Zml4dHVyZQ==", "Bearer test-token"} {
		message := cloudMessage()
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != header || r.Header.Get("X-Cerunite-Event-ID") != message.ID {
				t.Error("unexpected SMS request headers")
			}
			if r.Header.Values("X-Cerunite-Signature") != nil || r.Header.Values("X-Cerunite-Timestamp") != nil ||
				(header == "" && r.Header.Values("Authorization") != nil) {
				t.Error("unexpected optional headers")
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		status, err := sendWebhookSMS(t.Context(), connector.SMSConfig{Endpoint: server.URL, AuthenticationHeader: header}, message)
		server.Close()
		if err != nil || status != http.StatusNoContent {
			t.Fatal("unsigned SMS delivery failed", status, err)
		}
	}
}
