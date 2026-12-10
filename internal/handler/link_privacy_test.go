package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	authsvc "git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"github.com/gofiber/fiber/v3"
)

// linkIngressResult 在账号读取被阻止时，保留来自请求的响应
type linkIngressResult struct {
	response *http.Response
	err      error
}

// blockedAccountLinkRequest 证明链接接受不会等待账号读取或锁定
func blockedAccountLinkRequest(t *testing.T, app *fiber.App, email, purpose string) []byte {
	t.Helper()
	lock := database.E.NewSession()
	defer lock.Close()

	if err := lock.Begin(); err != nil {
		t.Fatal(err)
	}

	defer lock.Rollback()

	if _, err := lock.Exec("LOCK TABLE users IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}

	raw, err := json.Marshal(map[string]any{"email": email, "purpose": purpose})

	if err != nil {
		t.Fatal(err)
	}

	// 在账号表格仍不可用时，观察响应的完成情况
	request := httptest.NewRequest(http.MethodPost, "http://localhost:8080/api/v1/auth/link", bytes.NewReader(raw))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", "http://localhost:3000")
	request.Header.Set("X-Cerunite-Client", "web")
	result := make(chan linkIngressResult, 1)
	go func() {
		response, err := app.Test(request, fiber.TestConfig{Timeout: 5 * time.Second})
		result <- linkIngressResult{response, err}
	}()

	var received linkIngressResult
	blocked := false

	select {
	case received = <-result:
	case <-time.After(time.Second):
		blocked = true
	}

	if err := lock.Rollback(); err != nil {
		t.Fatal(err)
	}

	if blocked {
		received = <-result
	}

	if received.err != nil {
		t.Fatal(received.err)
	}

	defer received.response.Body.Close()

	if blocked {
		t.Fatal("email-link response waited for an account-dependent query")
	}

	body, err := io.ReadAll(received.response.Body)

	if err != nil || received.response.StatusCode != 200 {
		t.Fatal("email-link request exposed an account-dependent failure", received.response.StatusCode, err)
	}

	if purpose == "login" && len(received.response.Cookies()) == 0 {
		t.Fatal("email-link request omitted the anonymous browser binding")
	}

	return body
}

// TestLinkRequestPrivacy 检查在投递配置中是否不存在带有账号查询的相同接受条件
func TestLinkRequestPrivacy(t *testing.T) {
	for _, mode := range []string{"unconfigured", "configured", "disabled sender"} {
		t.Run(mode, func(t *testing.T) {
			fixture := newBoundaryFixture(t)

			if mode != "unconfigured" {
				sender := testutil.Connector(t, "smtp", map[string]any{"host": "127.0.0.1", "port": 2525, "from": "accounts@example.test", "tls": "starttls"}, nil)

				if mode == "disabled sender" {
					if _, err := database.E.Exec("UPDATE connectors SET enabled=false WHERE id=?", sender.ID); err != nil {
						t.Fatal(err)
					}
				}
			}

			disabledEmail := "disabled-link@example.test"
			disabled := &model.User{ID: security.UUID(), UID: security.UID(), Email: &disabledEmail, Disabled: true}

			if _, err := database.E.Insert(disabled); err != nil {
				t.Fatal(err)
			}

			// 在允许任何背景账号查询之前，先对比两种目的
			var baseline []byte

			for _, email := range []string{fixture.email, disabledEmail, "missing-link@example.test"} {
				for _, purpose := range []string{"login", "reset"} {
					body := blockedAccountLinkRequest(t, fixture.app, email, purpose)

					if baseline == nil {
						baseline = body
					} else if !bytes.Equal(body, baseline) {
						t.Fatal("link acceptance disclosed account or delivery state")
					}
				}
			}

			var requests, links int

			if err := database.E.DB().QueryRow("SELECT (SELECT count(*) FROM auth_link_requests),(SELECT count(*) FROM one_time_links)").Scan(
				&requests,
				&links,
			); err != nil || requests != 6 || links != 0 {
				t.Fatal("link issuance ran within the response path", requests, links, err)
			}

			err := authsvc.DrainLinkRequests(context.Background())

			if mode == "configured" && err != nil {
				t.Fatal(err)
			}

			if mode != "configured" && err == nil {
				t.Fatal("background delivery failure was discarded")
			}

			wantRequests, wantLinks := 2, 0

			if mode == "configured" {
				wantRequests, wantLinks = 0, 2
			}

			if err := database.E.DB().QueryRow("SELECT (SELECT count(*) FROM auth_link_requests),(SELECT count(*) FROM one_time_links)").Scan(
				&requests,
				&links,
			); err != nil || requests != wantRequests || links != wantLinks {
				t.Fatal("background issuance did not retain the expected request state", requests, links, err)
			}
		})
	}
}
