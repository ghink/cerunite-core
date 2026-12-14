package oidc

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httpfault"

	"github.com/lib/pq"
	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"go.gh.ink/json"
)

// TestDeviceGrantStorageFieldCompatibility 验证现有的令牌记录是否保持其设备绑定关系
func TestDeviceGrantStorageFieldCompatibility(t *testing.T) {
	const field = "device_authorization_id"
	const id = "device-grant-value"
	const stored = `{"DeviceAuthorizationID":"device-grant-value","ClientID":"client","SupportStamp":"stamp","NativeIdentityID":"native"}`
	var data TokenData
	if err := model.DecodeStoredJSON([]byte(stored), &data); err != nil || data.DeviceAuthorisationID != id ||
		data.ClientID != "client" || data.SupportStamp != "stamp" || data.NativeIdentityID != "native" {
		t.Fatalf("stored token device binding = %q, error %v", data.DeviceAuthorisationID, err)
	}

	// 新令牌只写入蛇形字段，保留设备绑定与授权范围
	raw, err := json.Marshal(&data)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil || fields[field] != id || fields["client_id"] != "client" ||
		fields["support_stamp"] != "stamp" || fields["native_identity_id"] != "native" || fields["DeviceAuthorizationID"] != nil {
		t.Fatalf("stored device grant field = %v, error %v", fields[field], err)
	}
}

// TestDeviceProtocolFailurePreservesClassification 检查授权拒绝是否仍然处于最终状态，即使服务中断的原因仍然存在
func TestDeviceProtocolFailurePreservesClassification(t *testing.T) {
	cause := &pq.Error{Code: "08006", Message: "private database detail"}

	for _, item := range []struct {
		err    error
		status int
		code   string
	}{
		{protocol.ErrInvalidGrant(), 400, "invalid_grant"},
		{protocol.ErrAccessDenied(), 400, "access_denied"},
		{apperrors.ErrOAuthAuthorisationPending, 400, "authorization_pending"},
		{cause, 500, "server_error"},
	} {
		response := httptest.NewRecorder()
		capture := &protocolResponse{ResponseWriter: response}
		deviceProtocolError(capture, apperrors.WithContext(item.err, "device.test"))

		if response.Code != item.status || !strings.Contains(response.Body.String(), item.code) || strings.Contains(response.Body.String(), "private") {
			t.Fatal("incorrect device failure response", response.Code)
		}

		if item.status == 500 && !errors.Is(capture.failure, cause) {
			t.Fatal("device outage lost its cause")
		}

		if item.status < 500 && capture.failure != nil {
			t.Fatal("grant rejection became a service outage")
		}
	}
}

// TestDeviceAccountFailureDistinguishesStorage 检查浏览器设备操作以保留不可用存储
func TestDeviceAccountFailureDistinguishesStorage(t *testing.T) {
	cause := &pq.Error{Code: "08006", Message: "private database detail"}
	err := deviceAccountFailure(cause, "device.client.lock")

	if status, _, known := httpfault.Classify(err); !known || status != 503 || !errors.Is(err, cause) {
		t.Fatal("device storage failure became a bad request")
	}

	err = deviceAccountFailure(apperrors.ErrOAuthUnauthorisedClient, "device.client.lock")

	if !errors.Is(err, apperrors.ErrOAuthUnauthorisedClient) || !apperrors.ClientFailure(err) {
		t.Fatal("rejected device application changed classification")
	}
}
