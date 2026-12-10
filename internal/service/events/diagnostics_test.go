package events

import (
	"context"
	"database/sql/driver"
	"errors"
	"net"
	"net/textproto"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/infra/logger"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"slices"

	"github.com/lib/pq"
	"go.gh.ink/toolbox/data"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// TestDrainRecordsFailedAttemptOnce 检查实际的队列边界记录，一旦失败则记录作业
func TestDrainRecordsFailedAttemptOnce(t *testing.T) {
	previousEngine, previousLogger := database.E, logger.L
	defer func() { database.E, logger.L = previousEngine, previousLogger }()
	core, logs := observer.New(zapcore.DebugLevel)
	logger.L = zap.New(core)
	claimed, saved := false, false

	database.E = testutil.SQLEngine(t, testutil.SQLFixture{
		Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
			columns := []string{"id", "kind", "endpoint_id", "event_id", "payload", "attempts"}
			if claimed {
				return testutil.SQLRows(columns), nil
			}
			claimed = true
			row := []driver.Value{int64(42), "email", "private endpoint", "private token", "invalid private payload", int64(1)}
			return testutil.SQLRows(columns, row), nil
		},
		Exec: func(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
			if strings.Contains(query, "last_result=$") {
				saved = hasDeliveryArgument(args, "failed") && hasDeliveryArgument(args, "invalid_payload")
			}
			return driver.RowsAffected(1), nil
		},
	})
	if err := Drain(context.Background()); err != nil {
		t.Fatal(err)
	}

	// 检查不可使用的载荷，在首次尝试时失败，并记录一次，不包含内容
	if !saved || logs.Len() != 1 {
		t.Fatal("failed attempt was not saved and logged exactly once", saved, logs.Len())
	}
	fields := logs.All()[0].ContextMap()
	if fields["job_id"] != int64(42) || fields["failure"] != "invalid_payload" || fields["operation"] != "delivery.send" || fields["state"] != "failed" {
		t.Fatal("missing delivery diagnostics", fields)
	}
	for _, field := range logs.All()[0].Context {
		if strings.Contains(field.String, "private") {
			t.Fatal("delivery diagnostics leaked job content")
		}
	}
}

// TestQueuedSMSSurvivesConnectorStorageFailure 如果发送方的查找失败，则任务将等待重试
func TestQueuedSMSSurvivesConnectorStorageFailure(t *testing.T) {
	previousEngine, previousLogger := database.E, logger.L
	defer func() { database.E, logger.L = previousEngine, previousLogger }()
	logger.L = zap.NewNop()
	payload := data.StrConcat(
		`{"phone":"+14155552671","locale":"en","brand":"Fixture","connector_id":"abc123def456","type":"account.password_change",`,
		`"created_at":"2026-11-14T02:11:09Z","template":{"id":"SMS_EN","sign_name":"Fixture"}}`,
	)
	claimed := false
	var pending bool

	database.E = testutil.SQLEngine(t, testutil.SQLFixture{
		Query: func(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
			if !strings.Contains(query, "delivery_jobs") {
				return nil, &pq.Error{Code: "08006", Message: "private connection detail"}
			}
			columns := []string{"id", "kind", "endpoint_id", "event_id", "payload", "attempts"}
			if claimed {
				return testutil.SQLRows(columns), nil
			}
			claimed = true
			return testutil.SQLRows(columns, []driver.Value{int64(7), "security_sms", "", "audit-7", payload, int64(1)}), nil
		},
		Exec: func(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
			if strings.Contains(query, "last_result=$") {
				pending = hasDeliveryArgument(args, "pending") && hasDeliveryArgument(args, "internal")
			}
			return driver.RowsAffected(1), nil
		},
	})

	if err := DrainMessages(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !pending {
		t.Fatal("a storage failure ended the queued SMS instead of leaving it for a retry")
	}
}

// hasDeliveryArgument 检查投递结果是否包含指定值，允许构建器调整列顺序
func hasDeliveryArgument(args []driver.NamedValue, value string) bool {
	return slices.ContainsFunc(args, func(arg driver.NamedValue) bool { return arg.Value == value })
}

// failureCategory 将投递失败与存储的有限类别关联起来
type failureCategory struct {
	cause    error
	category string
}

// transportCategories 列出传输层和远程层的故障及其类别
func transportCategories() []failureCategory {
	private := apperrors.WithContext(apperrors.WithCause(apperrors.ErrWebhookTransport, errors.New("private body")), "private_operation")
	return []failureCategory{
		{context.DeadlineExceeded, "timeout"},
		{apperrors.WithCause(apperrors.ErrWebhookTransport, context.DeadlineExceeded), "timeout"},
		{apperrors.WithCause(apperrors.ErrSMSTransport, apperrors.ErrDeliveryAddress), "address_blocked"},
		{apperrors.WithCause(apperrors.ErrSMSNotRetryable, apperrors.ErrDeliveryResolution), "dns"},
		{context.Canceled, "cancelled"},
		{&net.DNSError{Err: "private credentials", Name: "private destination"}, "dns"},
		{&textproto.Error{Code: 535, Msg: "private smtp response"}, "smtp_rejected"},
		{private, "rejected"},
		{errors.New("private unknown failure"), "internal"},
	}
}

// contentCategories 列出拒绝记录、不可用内容以及内部故障及其分类
func contentCategories() []failureCategory {
	refused := apperrors.WithCause(apperrors.ErrMailRejected, &textproto.Error{Code: 550})
	return []failureCategory{
		{apperrors.WithCause(apperrors.ErrMailDelivery, apperrors.ErrMailAuthenticationUnsupported), "rejected"},
		{apperrors.WithCause(apperrors.ErrMailDelivery, refused), "smtp_rejected"},
		{apperrors.ErrSecurityNoticeInvalid, "invalid_payload"},
		{apperrors.ErrDeliveryKindUnsupported, "invalid_payload"},
		{apperrors.WithCause(apperrors.ErrMailNotConfigured, apperrors.ErrConnectorNotConfigured), "rejected"},
		{apperrors.WithCause(apperrors.ErrConnectorsUnavailable, errors.New("private storage failure")), "internal"},
		{apperrors.WithCause(apperrors.ErrConnectorsUnavailable, &net.OpError{Op: "dial"}), "internal"},
		{apperrors.WithCause(apperrors.ErrPolicyUnavailable, &pq.Error{Code: "08006"}), "internal"},
		{apperrors.ErrBackgroundTaskPanic, "internal"},
		{apperrors.ErrWebhookSigningSecretMissing, "rejected"},
	}
}

// TestDeliveryDiagnosticsExcludeUntrustedCauses 检查稳定类别和机密脱敏信息
func TestDeliveryDiagnosticsExcludeUntrustedCauses(t *testing.T) {
	for _, test := range append(transportCategories(), contentCategories()...) {
		if got := deliveryFailure(test.cause); got != test.category {
			t.Fatal("incorrect delivery category", got, test.category)
		}
	}
}
