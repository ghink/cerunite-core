package apperrors

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/lib/pq"
)

// TestDiagnosticMergesContextAndRedactsCauses 检查连接的基础设施故障，仅保留安全的字段
func TestDiagnosticMergesContextAndRedactsCauses(t *testing.T) {
	pg := &pq.Error{Code: "23505", Table: "users", Constraint: "users_email_unique", Message: "private SQL", Detail: "private email", Where: "private query"}
	transport := &url.Error{Op: "Post", URL: "https://private:password@example.test/token?secret=private", Err: context.DeadlineExceeded}
	file := &os.PathError{Op: "open", Path: "/private/password", Err: syscall.ENOENT}
	err := WithResourceID(
		WithContext(WithCause(ErrServiceUnavailable, errors.Join(WithContext(pg, "database.write"), transport, file)), "account.save"),
		"user_123",
	)
	detail := Describe(err)

	if detail.Message != ErrServiceUnavailable.Error() || !slices.Equal(
		detail.Operations,
		[]string{"account.save", "database.write"},
	) || !slices.Equal(detail.ResourceIDs, []string{"user_123"}) {
		t.Fatal("nested context lost", detail)
	}

	if !slices.Contains(detail.Causes, CauseDetail{Type: "*pq.Error", Code: "23505", Table: "users", Constraint: "users_email_unique"}) {
		t.Fatal("database cause lost", detail)
	}

	raw, failure := json.Marshal(detail)

	if failure != nil || strings.Contains(string(raw), "private") || strings.Contains(string(raw), "password") {
		t.Fatal("unsafe cause data included", failure)
	}

	if !strings.Contains(string(raw), "deadline exceeded") || !strings.Contains(string(raw), "no such file") {
		t.Fatal("typed failure reason lost")
	}

	if !errors.Is(err, pg) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("diagnostics changed the cause chain")
	}
}

// equivalentCause 模拟能匹配特定哨兵并保留底层原因的错误
type equivalentCause struct{ error }

// Is 将当前错误与 io.ErrUnexpectedEOF 哨兵匹配
func (equivalentCause) Is(target error) bool { return target == io.ErrUnexpectedEOF }

// Unwrap 返回底层错误，供诊断代码单独记录
func (e equivalentCause) Unwrap() error { return e.error }

// TestDiagnosticMatchesEachCauseOnce 验证等效的哨兵及其子节点保持不同的原因
func TestDiagnosticMatchesEachCauseOnce(t *testing.T) {
	err := WithContext(errors.Join(equivalentCause{io.EOF}, context.Canceled), "stream.read")
	reasons := make([]string, 0, 3)
	for _, cause := range Describe(err).Causes {
		if cause.Reason != "" {
			reasons = append(reasons, cause.Reason)
		}
	}
	if !slices.Equal(reasons, []string{"interrupted input", "end of input", "cancelled"}) {
		t.Fatalf("unexpected diagnostic reasons %v", reasons)
	}
}

// cyclicDiagnosticError 提供了一个错误，其文本绝不能被评估
type cyclicDiagnosticError struct{}

// Error 拒绝渲染任意上游文本的尝试
func (*cyclicDiagnosticError) Error() string { panic("diagnostic text must not be called") }

// Unwrap 返回相同的错误以尝试突破限制
func (e *cyclicDiagnosticError) Unwrap() error { return e }

// TestDiagnosticBoundsTraversal 验证循环链和 URL 标识符是否保持受限状态并进行了隐去处理
func TestDiagnosticBoundsTraversal(t *testing.T) {
	detail := Describe(&cyclicDiagnosticError{})

	if detail.Message != ErrInternal.Error() || len(detail.Causes) != 1 {
		t.Fatal("cyclic error was not bounded")
	}

	err := WithResourceID(ErrInternal, "https://client.example.test/metadata?private=credential")
	detail = Describe(err)

	if len(detail.ResourceIDs) != 1 || !strings.HasPrefix(detail.ResourceIDs[0], "url_") || strings.Contains(detail.ResourceIDs[0], "private") {
		t.Fatal("URL identifier lost or disclosed")
	}

	if Describe(err).ResourceIDs[0] != detail.ResourceIDs[0] {
		t.Fatal("resource fingerprint changed")
	}
}
