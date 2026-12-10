package apperrors

import (
	"errors"
	"reflect"
	"testing"
)

// TestConnectorDependencyContext 保留公共分类和所有有界诊断参考
func TestConnectorDependencyContext(t *testing.T) {
	err := WithResourceID(WithConnectorDependency(ErrMessageConnectorReferenced, "application", "client_123", "messaging.routes.email.reset"), "connector_123")
	var dependency *ConnectorDependencyError
	if !errors.Is(err, ErrMessageConnectorReferenced) || !errors.As(err, &dependency) {
		t.Fatal("dependency chain lost its sentinel or reference")
	}
	status, message, known := classify(err)
	if !known || status != KindConflict || message != ErrMessageConnectorReferenced.Error() {
		t.Fatal("incorrect dependency classification")
	}
	diagnostic := Describe(err)
	if !reflect.DeepEqual(diagnostic.ResourceIDs, []string{"connector_123", "client_123"}) ||
		!reflect.DeepEqual(diagnostic.Operations, []string{"application.messaging.routes.email.reset"}) {
		t.Fatal("dependency diagnostic context was lost", diagnostic)
	}
	invalid := WithConnectorDependency(ErrConnectorPolicyReferenced, "instance\nsecret", "token=private", "breach_check?secret").(*ConnectorDependencyError)
	if invalid.Source != "" || invalid.ResourceID != "" || invalid.Field != "" {
		t.Fatal("unbounded dependency context retained")
	}
}
