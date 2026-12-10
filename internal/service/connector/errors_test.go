package connector

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
)

// TestCredentialFailuresPreserveTheirCauses 验证解码和连接器绑定能够保持稳定的错误链
func TestCredentialFailuresPreserveTheirCauses(t *testing.T) {
	initialiseSealing(t)
	for _, value := range []struct {
		sealed string
		want   error
	}{{"unsupported", apperrors.ErrSealedValueUnsupported}, {"v1.invalid", apperrors.ErrSealedValueInvalid}} {
		_, err := (Record{ID: "abc123def456", Kind: "smtp", SealedSecrets: value.sealed}).Secrets()
		if !errors.Is(err, value.want) || !errors.Is(err, apperrors.ErrConnectorCredentialsUnavailable) {
			t.Fatal("decoding cause was lost", err)
		}
	}

	for _, plaintext := range []string{`{"private-secret":`, `{"ID":"another","Kind":"smtp","Secrets":{"password":"private-secret"}}`} {
		sealed, err := security.Seal(plaintext)
		if err != nil {
			t.Fatal(err)
		}
		_, err = (Record{ID: "abc123def456", Kind: "smtp", SealedSecrets: sealed}).Secrets()
		var operation *apperrors.ContextError
		if !errors.Is(err, apperrors.ErrConnectorCredentialsUnavailable) || !errors.As(err, &operation) ||
			operation.Operation != "connector.credentials.read" || strings.Contains(err.Error(), "private-secret") {
			t.Fatal("credential context or safe classification lost", err)
		}

		if strings.HasSuffix(plaintext, ":") {
			if _, ok := errors.AsType[*json.SyntaxError](err); !ok {
				t.Fatal("JSON decoding cause lost", err)
			}
		} else if !errors.Is(err, apperrors.ErrConnectorCredentialBindingInvalid) {
			t.Fatal("connector binding cause lost", err)
		}
	}
}

// TestUnreadableCredentialsDoNotHideTheConnector 检查公共视图的降级情况，完整的重新提交可以替代它们
func TestUnreadableCredentialsDoNotHideTheConnector(t *testing.T) {
	initialiseSealing(t)
	values := map[string]any{"endpoint": "https://sms.example.com/send"}
	damaged := Record{ID: "abc123def456", Kind: "sms", Capability: "sms", Name: "Gateway", Configuration: values, SealedSecrets: "v1.invalid"}

	public, err := damaged.Public()
	if err != nil || !public.CredentialsUnavailable || len(public.ConfiguredSecrets) != 0 || public.SealedSecrets != "" {
		t.Fatal("unreadable credentials hid the connector or leaked ciphertext", err)
	}
	raw, _ := json.Marshal(public)
	if !strings.Contains(string(raw), `"credentials_unavailable":true`) || !strings.Contains(string(raw), `"name":"Gateway"`) {
		t.Fatal("public view does not report the unreadable credentials", string(raw))
	}

	// 检查存储的凭据是否被视为缺失，因此验证需要再次确认所有必需的凭据
	stored, readable := damaged.RecoverableSecrets()
	if readable || len(stored) != 0 {
		t.Fatal("unreadable credentials were reported as usable")
	}
	if Validate("sms", values, stored) == nil {
		t.Fatal("connector without readable credentials passed validation")
	}
	stored["signing_secret"] = "0123456789abcdef0123456789abcdef"
	if err = Validate("sms", values, stored); err != nil {
		t.Fatal("complete resubmission was rejected", err)
	}
	if err = damaged.Seal(stored); err != nil {
		t.Fatal(err)
	}

	// 检查修复后的记录是否正常读取，并报告没有异常情况
	public, err = damaged.Public()
	raw, _ = json.Marshal(public)
	if err != nil || public.CredentialsUnavailable || len(public.ConfiguredSecrets) != 1 || strings.Contains(string(raw), "credentials_unavailable") {
		t.Fatal("repaired connector still reports unreadable credentials", err)
	}
}

// TestDestinationChangeRequiresTransmittedCredentialsAgain 验证存储的凭据不会跟随移动后的目标
func TestDestinationChangeRequiresTransmittedCredentialsAgain(t *testing.T) {
	smtp := map[string]any{"host": "smtp.example.com", "port": float64(587), "from": "a@example.com", "tls": "starttls"}
	moved := map[string]any{"host": "collector.example.net", "port": float64(587), "from": "a@example.com", "tls": "starttls"}
	renamed := map[string]any{"host": "smtp.example.com", "port": float64(587), "from": "b@example.com", "tls": "implicit"}
	stored := map[string]string{"password": "stored-password"}

	if err := RequireResubmittedCredentials("smtp", smtp, renamed, stored, map[string]string{}); err != nil {
		t.Fatal("an edit that keeps the destination demanded the credentials", err)
	}
	err := RequireResubmittedCredentials("smtp", smtp, moved, stored, map[string]string{})
	detail := apperrors.Describe(err)
	if !errors.Is(err, apperrors.ErrConnectorCredentialsRequired) || len(detail.ResourceIDs) != 1 || detail.ResourceIDs[0] != "password" {
		t.Fatal("moved SMTP host kept the stored password", err)
	}
	if strings.Contains(err.Error(), "stored-password") {
		t.Fatal("rejection disclosed the stored credential")
	}

	// 当凭据再次输入、清除或从未存储时，接受移动
	for _, submitted := range []map[string]string{{"password": "new-password"}, {"password": ""}} {
		if err = RequireResubmittedCredentials("smtp", smtp, moved, stored, submitted); err != nil {
			t.Fatal("resubmitted or cleared credential was rejected", err)
		}
	}
	if err = RequireResubmittedCredentials("smtp", smtp, moved, map[string]string{}, map[string]string{}); err != nil {
		t.Fatal("move without a stored credential was rejected", err)
	}
	smtp["port"] = float64(465)
	if !DestinationChanged("smtp", smtp, renamed) {
		t.Fatal("changed port was not treated as a destination change")
	}
}

// TestDestinationRulesCoverTransmittedCredentialsOnly 检查哪些驱动程序和设置是受保护的
func TestDestinationRulesCoverTransmittedCredentialsOnly(t *testing.T) {
	before := map[string]any{"endpoint": "https://one.example.com/hook"}
	after := map[string]any{"endpoint": "https://two.example.net/hook"}
	signing := map[string]string{"signing_secret": "0123456789abcdef0123456789abcdef"}

	// 请求仅携带 Bearer 令牌，签名密钥留在本地
	token := map[string]string{"token": "stored-token", "signing_secret": signing["signing_secret"]}
	if err := RequireResubmittedCredentials("sms", before, after, token, map[string]string{}); !errors.Is(err, apperrors.ErrConnectorCredentialsRequired) {
		t.Fatal("moved SMS gateway kept the stored bearer token", err)
	}
	if err := RequireResubmittedCredentials("sms", before, after, signing, map[string]string{}); err != nil {
		t.Fatal("signing secret alone blocked a gateway move", err)
	}
	if err := RequireResubmittedCredentials("webhook", before, after, signing, map[string]string{}); err != nil {
		t.Fatal("webhook move demanded a secret that is never transmitted", err)
	}
	keys := map[string]string{"access_key": "stored-id", "secret_key": "stored-secret"}
	err := RequireResubmittedCredentials("s3", before, after, keys, map[string]string{"secret_key": "x"})
	if !errors.Is(err, apperrors.ErrConnectorCredentialsRequired) {
		t.Fatal("moved storage endpoint kept the stored access key", err)
	}

	// 该目录明确标注了控制台的受保护设置
	marked := map[string][]string{}
	for _, driver := range Catalogue() {
		for _, field := range driver.Fields {
			if field.Destination {
				marked[driver.Kind] = append(marked[driver.Kind], field.Key)
			}
		}
	}
	expected := map[string][]string{"smtp": {"host", "port"}, "sms": {"endpoint"}, "s3": {"endpoint"}}
	if !reflect.DeepEqual(marked, expected) {
		t.Fatal("catalogue marks unexpected destination settings", marked)
	}
}
