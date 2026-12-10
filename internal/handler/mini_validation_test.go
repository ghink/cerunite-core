package handler

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"
	"go.gh.ink/toolbox/data"
)

// TestOwnedMiniFieldValidation 检查私有凭据失败和完整的事务回滚
func TestOwnedMiniFieldValidation(t *testing.T) {
	base := newBoundaryFixture(t)
	console := newAdminUserFixture(t, base.app)
	before := miniValidationCounts(t)

	for _, locale := range []string{"en", "zh-CN"} {
		for _, test := range miniValidationCases(t) {
			t.Run(data.StrConcat(locale, "/", test.name), func(t *testing.T) {
				raw, err := json.Marshal(test.payload)

				if err != nil {
					t.Fatal(err)
				}

				response := configurationValidationRawRequest(t, console, "", "POST", "/clients", locale, raw)
				requireFieldValidation(t, response, locale, test)
			})
		}
	}

	if after := miniValidationCounts(t); before != after {
		t.Fatal("rejected credentials persisted an application, connection or success audit")
	}
}

// miniValidationCounts 一次性读取应用创建时提交的所有记录
func miniValidationCounts(t *testing.T) [3]int64 {
	t.Helper()
	var counts [3]int64

	for index, bean := range []any{new(model.Client), new(identity.Connection), new(model.Audit)} {
		query := database.E.NewSession()
		if index == 2 {
			query.Where("event=?", "admin.client_created")
		}
		count, err := query.Count(bean)
		query.Close()

		if err != nil {
			t.Fatal(err)
		}

		counts[index] = count
	}

	return counts
}

// miniValidationCases 创建独立的、格式错误的凭据，无需真实的平台密钥
func miniValidationCases(t *testing.T) []fieldValidationCase {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)

	if err != nil {
		t.Fatal(err)
	}

	private := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	public := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&key.PublicKey)}))
	var cases []fieldValidationCase

	// 每次只覆盖一个凭据，同时满足之前的验证规则
	for _, item := range []struct {
		name, platform, field, value string
		fault                        *apperrors.Fault
		minimum, maximum             int
	}{

		{"platform", "wechat", "platform", "alipay", apperrors.ErrFieldIncompatible, 0, 0},

		{"wechat-id", "wechat", "app_id", "private-rejected-value", apperrors.ErrFieldText, 0, 0},

		{"secret-length", "wechat", "app_secret", "private-rejected-value", apperrors.ErrFieldTextLength, 32, 32},

		{"secret-characters", "wechat", "app_secret", strings.Repeat("z", 32), apperrors.ErrFieldText, 0, 0},

		{"wechat-private", "wechat", "private_key", "private-rejected-value", apperrors.ErrFieldIncompatible, 0, 0},

		{"wechat-public", "wechat", "public_key", "private-rejected-value", apperrors.ErrFieldIncompatible, 0, 0},

		{"alipay-id", "alipay", "app_id", "private-rejected-value", apperrors.ErrFieldText, 0, 0},

		{"alipay-secret", "alipay", "app_secret", "private-rejected-value", apperrors.ErrFieldIncompatible, 0, 0},

		{"private-key", "alipay", "private_key", "private-rejected-value", apperrors.ErrFieldText, 0, 0},

		{"public-key", "alipay", "public_key", "private-rejected-value", apperrors.ErrFieldText, 0, 0},

		{"matching-keys", "alipay", "public_key", public, apperrors.ErrFieldIncompatible, 0, 0},

		{"private-size", "alipay", "private_key", strings.Repeat("x", 1+(32<<10)), apperrors.ErrFieldTextLength, 1, 32 << 10},

		{"public-size", "alipay", "public_key", strings.Repeat("x", 1+(16<<10)), apperrors.ErrFieldTextLength, 1, 16 << 10},
	} {
		credentials := map[string]string{"platform": item.platform, "app_id": "wx0011223344556677", "app_secret": strings.Repeat("a", 32)}

		if item.platform == "alipay" {
			credentials = map[string]string{"platform": "alipay", "app_id": "2026000011223344", "private_key": private, "public_key": public}
		}

		credentials[item.field] = item.value
		payload := map[string]any{
			"name":             "Rejected credential fixture",
			"kind":             "public",
			"application_type": data.StrConcat(item.platform, "_mini"),
			"mini_program":     credentials,
		}
		cases = append(cases, fieldValidationCase{item.name, data.StrConcat("mini_program.", item.field), payload, item.fault, item.minimum, item.maximum})
	}

	return cases
}
