package apperrors

import (
	"errors"
	"io"
	"regexp"
	"testing"
)

// classify 返回断言失败时的类型和稳定消息
func classify(err error) (Kind, string, bool) {
	fault, known := Resolve(err)

	if !known {
		return 0, "", false
	}

	return fault.Kind(), fault.Error(), true
}

// TestFaultCatalogueIsUnambiguous 验证每个错误都有一个唯一的格式良好的代码、一个唯一的消息和一种类型
func TestFaultCatalogueIsUnambiguous(t *testing.T) {
	code := regexp.MustCompile(`^[a-z][a-z0-9]*(_[a-z0-9]+)*$`)
	message := regexp.MustCompile(`^[a-z0-9][^A-Z\n.!?]*$`)
	codes, messages := map[string]bool{}, map[string]bool{}
	faults := Faults()

	if len(faults) < 300 {
		t.Fatalf("catalogue lists only %d faults", len(faults))
	}

	for _, fault := range faults {
		if !code.MatchString(fault.Code()) || len(fault.Code()) > 64 || codes[fault.Code()] {
			t.Errorf("fault code %q is malformed or repeated", fault.Code())
		}

		if !message.MatchString(fault.Error()) || messages[fault.Error()] {
			t.Errorf("fault message %q is malformed or repeated", fault.Error())
		}

		if fault.Kind() < KindInvalid || fault.Kind() > KindMethodNotAllowed {
			t.Errorf("fault %q has no kind", fault.Code())
		}

		codes[fault.Code()], messages[fault.Error()] = true, true

		wrapped := WithResourceID(WithContext(WithCause(fault, io.EOF), "fixture.operation"), "fixture")
		resolved, ok := Resolve(wrapped)
		var typed *Fault
		if !ok || resolved != fault || !errors.Is(wrapped, fault) || !errors.Is(wrapped, io.EOF) || !errors.As(wrapped, &typed) || typed != fault {
			t.Errorf("fault %q lost its identity through nested wrappers", fault.Code())
		}
	}
}

// TestJoinedCausesRetainExplicitClassification 验证外部错误是否支配每一个连接顺序
func TestJoinedCausesRetainExplicitClassification(t *testing.T) {
	for _, joined := range []error{
		errors.Join(ErrPlatformInput, ErrPlatformUnavailable),
		errors.Join(ErrPlatformUnavailable, ErrPlatformInput),
	} {
		wrapped := WithCause(nil, joined)
		var fault *Fault
		if !errors.As(wrapped, &fault) || fault != ErrInternal || wrapped.Error() != ErrInternal.Error() {
			t.Fatal("joined error lacked a safe fallback classification")
		}
		if !errors.Is(wrapped, ErrPlatformInput) || !errors.Is(wrapped, ErrPlatformUnavailable) {
			t.Fatal("joined causes lost their identity")
		}
	}
}

// TestFaultClassificationSurvivesWrapping 通过上下文、原因和关联链来验证代码和类型
func TestFaultClassificationSurvivesWrapping(t *testing.T) {
	wrapped := WithResourceID(WithContext(WithCause(ErrPolicyUnavailable, io.ErrUnexpectedEOF), "policy.read"), "identity")
	joined := errors.Join(io.EOF, wrapped)

	for _, err := range []error{wrapped, joined} {
		fault, known := Resolve(err)

		if !known || fault != ErrPolicyUnavailable || fault.Code() != "policy_unavailable" || fault.Kind() != KindUnavailable {
			t.Fatal("wrapped fault lost its code or kind")
		}

		if !Known(err) || !ServerFailure(err) || ClientFailure(err) || !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatal("wrapped fault lost its failure class or cause")
		}
	}

	// 可纠正的调用者导致的未分类失败会被区分出来
	if !ClientFailure(ErrRequestInvalid) || ServerFailure(ErrRequestInvalid) || !ErrRequestInvalid.Public() {
		t.Fatal("caller failure was classified as a server failure")
	}

	if Known(io.EOF) || ServerFailure(io.EOF) || ClientFailure(io.EOF) || ErrInternal.Public() {
		t.Fatal("unclassified or internal failure was treated as public")
	}

	if detail := Describe(wrapped); detail.Code != "policy_unavailable" || detail.Message != ErrPolicyUnavailable.Error() {
		t.Fatal("diagnostic lost the fault code")
	}
}

// TestFaultCatalogueCopyIsIndependent 验证调用者无法修改声明的目录
func TestFaultCatalogueCopyIsIndependent(t *testing.T) {
	first := Faults()
	first[0] = nil

	if Faults()[0] == nil {
		t.Fatal("catalogue copy shares storage with the declarations")
	}
}
