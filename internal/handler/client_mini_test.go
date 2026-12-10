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
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"
	"go.gh.ink/toolbox/data"
)

// testApplicationMiniCredentials 验证原子注册和与应用相关的凭据
func testApplicationMiniCredentials(t *testing.T, ad func(string, string, any, int) map[string]any) {
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	platform, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(&platform.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	privatePEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(private)}))

	publicPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public}))
	inputs := []map[string]any{
		{"platform": "wechat", "app_id": "wx0011223344556677", "app_secret": strings.Repeat("a", 32)},
		{"platform": "alipay", "app_id": "2026000011223344", "private_key": privatePEM, "public_key": publicPEM},
	}
	for _, credentials := range inputs {
		t.Run(credentials["platform"].(string), func(t *testing.T) {
			// 先验证注册操作的原子性，再测试凭据替换和身份冲突
			payload := map[string]any{"name": "Owned mini fixture", "kind": "public", "application_type": data.StrConcat(credentials["platform"].(string), "_mini"),
				"mini_program": credentials}
			created := ad("POST", "/clients", payload, 200)
			clientID := created["client_id"].(string)
			requireOwnedMiniAudit(t, clientID, credentials)
			defer database.E.ID(clientID).Delete(new(model.Client))
			var connection identity.Connection
			found, err := database.E.Where("client_id=?", clientID).Get(&connection)

			if err != nil || !found || connection.Platform != credentials["platform"] || connection.AppID != credentials["app_id"] ||
				connection.AccessMode != "direct" || connection.Status != "active" {
				t.Fatal("application credentials were not created atomically", err)
			}
			opened, err := identity.OpenDirect(&connection)
			if err != nil || opened.AppID != credentials["app_id"] {
				t.Fatal("application credentials were not encrypted correctly", err)
			}
			encoded, _ := json.Marshal(created)
			if strings.Contains(string(encoded), privatePEM) || strings.Contains(string(encoded), strings.Repeat("a", 32)) {
				t.Fatal("registration disclosed mini-program credentials")
			}
			rows := ad("GET", data.StrConcat("/clients/", clientID, "/mini-programs"), nil, 200)["items"].([]any)

			if len(rows) != 1 {
				t.Fatal("application should expose one credential group")
			}
			ad("POST", data.StrConcat("/clients/", clientID, "/mini-programs/direct"), credentials, 409)
			credentials["connection_id"], credentials["authority_epoch"] = connection.ID, connection.AuthorityEpoch
			ad("POST", data.StrConcat("/clients/", clientID, "/mini-programs/direct"), credentials, 200)
			delete(credentials, "connection_id")
			delete(credentials, "authority_epoch")
			mismatch := map[string]any{"platform": "wechat", "app_id": "wx8899001122334455", "app_secret": strings.Repeat("b", 32)}

			if connection.Platform == "wechat" {
				mismatch["platform"] = "alipay"
			}
			ad("POST", data.StrConcat("/clients/", clientID, "/mini-programs/direct"), mismatch, 400)
			ad("PATCH", data.StrConcat("/clients/", clientID), map[string]any{"name": "Owned mini fixture", "kind": "public", "application_type": "spa"}, 400)
			payload["name"] = "Duplicate mini rollback"
			ad("POST", "/clients", payload, 409)
			count, err := database.E.Where("name=?", "Duplicate mini rollback").Count(new(model.Client))
			if err != nil || count != 0 {
				t.Fatal("duplicate credentials left an application behind", err)
			}
		})
	}

	payload := map[string]any{"name": "Invalid mini rollback", "kind": "public", "application_type": "wechat_mini",
		"mini_program": map[string]string{"platform": "wechat", "app_id": "wx7788990011223344", "app_secret": "invalid"}}
	ad("POST", "/clients", payload, 400)
	count, err := database.E.Where("name=?", "Invalid mini rollback").Count(new(model.Client))
	if err != nil || count != 0 {
		t.Fatal("invalid credentials left an application behind", err)
	}
	payload["application_type"] = "alipay_mini"
	ad("POST", "/clients", payload, 400)
}
