package handler

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"go.gh.ink/toolbox/data"
)

// testPlatformConnectors 同时执行平台凭据生命周期和类别隔离
func testPlatformConnectors(t *testing.T, request func(string, string, any, int) map[string]any) {
	t.Helper()
	previous := config.Get().URLs.API
	config.Get().URLs.API = "https://api.example.test"
	defer func() { config.Get().URLs.API = previous }()
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	platform, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	privatePEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(private)}))
	publicPEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&platform.PublicKey)}))

	// 通过包含完整凭据集的平台路由来测试每个提供方
	for _, kind := range []string{"wechat", "alipay"} {
		configuration := map[string]any{"component_app_id": "platform-test-wechat"}
		credentials := map[string]string{"component_secret": "synthetic-component-secret", "callback_token": "synthetic-callback-token",
			"encoding_aes_key": base64.RawStdEncoding.EncodeToString(make([]byte, 32))}
		if kind == "alipay" {
			configuration = map[string]any{"app_id": "platform-test-alipay", "public_key": publicPEM}
			credentials = map[string]string{"private_key": privatePEM}
		}
		payload := map[string]any{"kind": kind, "name": "Platform fixture", "configuration": configuration, "secrets": credentials, "enabled": false}
		request("POST", "/connectors", payload, 400)
		created := request("POST", "/platforms", payload, 200)
		id := created["id"].(string)
		defer database.E.ID(id).Delete(new(connector.Record))
		raw, err := json.Marshal(created)

		if err != nil || strings.Contains(string(raw), "synthetic-component-secret") || strings.Contains(string(raw), "PRIVATE KEY") {
			t.Fatal("platform creation disclosed credentials", err)
		}
		request("DELETE", data.StrConcat("/connectors/", id), map[string]int{"revision": 1}, 404)
		payload["revision"], payload["name"], payload["secrets"] = 1, "Updated platform", map[string]string{}
		request("PATCH", data.StrConcat("/connectors/", id), payload, 400)
		updated := request("PATCH", data.StrConcat("/platforms/", id), payload, 200)
		if updated["revision"] != float64(2) {
			t.Fatal("platform edit did not advance revision")
		}
		stored, err := connector.Get(context.Background(), id)

		if err != nil {
			t.Fatal(err)
		}
		secrets, err := stored.Secrets()
		if err != nil {
			t.Fatal(err)
		}
		for key, value := range credentials {
			if secrets[key] != value {
				t.Fatal("platform edit lost an omitted credential")
			}
		}
		catalogue := request("GET", "/platforms", nil, 200)

		if len(catalogue["drivers"].([]any)) != 2 {
			t.Fatal("platform catalogue includes service drivers")
		}
		for _, item := range request("GET", "/connectors", nil, 200)["items"].([]any) {
			if item.(map[string]any)["id"] == id {
				t.Fatal("platform leaked into service catalogue")
			}
		}
		request("DELETE", data.StrConcat("/platforms/", id), map[string]int{"revision": 1}, 409)
		request("DELETE", data.StrConcat("/platforms/", id), map[string]int{"revision": 2}, 200)
	}
	service := request("POST", "/connectors", map[string]any{"kind": "smtp", "name": "Category fixture", "enabled": false,
		"configuration": map[string]any{"host": "smtp.example.test", "port": 587, "tls": "starttls", "from": "a@example.test"}}, 200)
	id := service["id"].(string)
	defer database.E.ID(id).Delete(new(connector.Record))
	request("DELETE", data.StrConcat("/platforms/", id), map[string]int{"revision": 1}, 404)
	request("DELETE", data.StrConcat("/connectors/", id), map[string]int{"revision": 1}, 200)
}
