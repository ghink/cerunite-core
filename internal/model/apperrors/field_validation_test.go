package apperrors

import (
	"errors"
	"testing"
)

// TestFieldValidation 在不保留格式错误的路径的情况下，保留类别和安全的字段边界
func TestFieldValidation(t *testing.T) {
	err := WithFieldRange(ErrFieldNumberRange, "access_token_seconds", 60, 3600)
	var field *FieldValidationError
	var context *ContextError
	status, message, known := classify(err)

	if !errors.Is(err, ErrFieldNumberRange) || !errors.As(err, &field) || !errors.As(err, &context) ||
		field.Field != "access_token_seconds" || field.Minimum == nil || *field.Minimum != 60 || field.Maximum == nil || *field.Maximum != 3600 ||
		field.Unit != "number" || context.Operation != "validation.access_token_seconds" ||
		!known || status != KindInvalid || message != ErrFieldNumberRange.Error() {
		t.Fatal("field validation lost its category, context or limits")
	}

	for _, path := range []string{"", "name\nprivate", "secrets=private"} {
		if wrapped := WithFieldRange(ErrFieldText, path, 0, 80); wrapped != ErrFieldText {
			t.Fatal("malformed field path entered validation metadata")
		}
	}

	if WithField(nil, "name") != nil || WithFieldRange(nil, "name", 0, 80) != nil {
		t.Fatal("successful validation became an error")
	}

	if WithFieldRange(err, "invalid=field", 1, 2) != err || *field.Minimum != 60 || *field.Maximum != 3600 {
		t.Fatal("an invalid field path mutated existing validation bounds")
	}

	plain := WithFieldRange(ErrFieldNumberRange, "name", 80, 0).(*FieldValidationError)

	if plain.Minimum != nil || plain.Maximum != nil {
		t.Fatal("inverted validation limits were exposed")
	}

	bytes := WithFieldByteRange(ErrFieldTextLength, "block_words", 0, 128).(*FieldValidationError)

	if bytes.Unit != "bytes" || *bytes.Maximum != 128 || !errors.Is(bytes, ErrFieldTextLength) {
		t.Fatal("byte limits lost their unit or original failure")
	}
}
