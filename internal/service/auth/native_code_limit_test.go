package auth

import (
	"context"
	"database/sql/driver"
	"errors"
	"strconv"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"go.gh.ink/toolbox/xfmt"
)

// nativeQuotaFixture 将独立的 Redis 配额与不可用的邮件传输层相结合
func nativeQuotaFixture(t *testing.T) {
	t.Helper()
	newCodeRedisFixture(t)
	previous := database.E
	t.Cleanup(func() { database.E = previous })
	database.E = testutil.SQLEngine(t, testutil.SQLFixture{Query: func(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
		if strings.Contains(query, "oidc_clients") {
			return testutil.SQLRows([]string{"id"}, []driver.Value{args[0].Value}), nil
		}
		return testutil.SQLRows([]string{"value"}), nil
	}, Exec: acceptCodeHistoryInsert(t)})
}

// TestNativeCodeQuotaSeparatesPrincipals 验证共享后端地址是否不共享单个代码配额
func TestNativeCodeQuotaSeparatesPrincipals(t *testing.T) {
	nativeQuotaFixture(t)

	for index := range 30 {
		principal := CodePrincipal{ClientID: "application", SubjectHash: security.Digest(strconv.Itoa(index))}
		_, err := SendNativeCode(context.Background(), xfmt.Sprintf("person%d@example.test", index), "binding", "", "192.0.2.1", principal)

		if !errors.Is(err, apperrors.ErrMailNotConfigured) {
			t.Fatal("another principal consumed this code allowance", index, err)
		}
	}

	principal := CodePrincipal{ClientID: "application", SubjectHash: security.Digest("limited-principal")}

	for index := range 13 {
		_, err := SendNativeCode(context.Background(), xfmt.Sprintf("limited%d@example.test", index), "binding", "", "192.0.2.1", principal)
		want := apperrors.ErrMailNotConfigured

		if index == 12 {
			want = apperrors.ErrAuthenticationRateLimited
		}

		if !errors.Is(err, want) {
			t.Fatal("principal quota not enforced", index, err)
		}
	}

	principal.ClientID = "other-application"

	if _, err := SendNativeCode(
		context.Background(),
		"separate@example.test",
		"binding",
		"",
		"192.0.2.1",
		principal,
	); !errors.Is(err, apperrors.ErrMailNotConfigured) {
		t.Fatal("another application consumed this code allowance", err)
	}
}

// TestNativeCodeQuotaRetainsDestinationLimits 检查另一个平台账号是否无法绕过联系人的全局配额
func TestNativeCodeQuotaRetainsDestinationLimits(t *testing.T) {
	nativeQuotaFixture(t)

	for index := range 2 {
		principal := CodePrincipal{ClientID: "application", SubjectHash: security.Digest(strconv.Itoa(index))}
		_, err := SendNativeCode(context.Background(), "same@example.test", "binding", "", "192.0.2.1", principal)
		want := apperrors.ErrMailNotConfigured

		if index == 1 {
			want = apperrors.ErrAuthenticationRateLimited
		}

		if !errors.Is(err, want) {
			t.Fatal("destination limit bypassed", err)
		}
	}

	if _, err := SendNativeCode(
		context.Background(),
		"invalid@example.test",
		"binding",
		"",
		"192.0.2.1",
		CodePrincipal{},
	); !errors.Is(err, apperrors.ErrRequestInvalid) {
		t.Fatal("unverified native principal accepted", err)
	}
}
