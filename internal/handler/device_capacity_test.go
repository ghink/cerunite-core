package handler

import (
	"context"
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"github.com/gofiber/fiber/v3"
)

// deviceSourceRequest 提供可信测试代理报告的地址
func (fixture *deviceFixture) deviceSourceRequest(t *testing.T, address string) *http.Request {
	t.Helper()
	request := fixture.formRequest(t, "/device_authorization", url.Values{"client_id": {fixture.client.ID}})
	request.Header.Set("X-Forwarded-For", address)
	return request
}

// resetDeviceSourceRate 仅移除所选测试地址的短暂创建窗口
func resetDeviceSourceRate(t *testing.T, address string) {
	t.Helper()

	if err := cache.R.Del(context.Background(), testutil.Must(cache.Key("limit:device-create", address))).Err(); err != nil {
		t.Fatal(err)
	}
}

// TestDevicePendingCapacityIsolatesSources 在多个速率窗口中，将某个来源的容量保持在应用容量以下
func TestDevicePendingCapacityIsolatesSources(t *testing.T) {
	base := newBoundaryFixture(t)
	enableDeviceTest(t, true)
	app := fiber.New(routingConfig("0.0.0.0"))
	registerProtocolRoutes(app)

	for _, name := range []string{"IPv4", "IPv6 network", "untrusted forwarding"} {
		t.Run(name, func(t *testing.T) {
			fixture := newDeviceFixture(t, app, &base.key.PublicKey, name)
			address, sibling, other := "192.0.2.21", "192.0.2.21", "192.0.2.22"

			if name == "IPv6 network" {
				address, sibling, other = "2001:db8:21::1", "2001:0db8:0021:0::2", "2001:db8:22::1"
			}

			if name == "untrusted forwarding" {
				fixture.app = base.app
				address, sibling, other = "198.51.100.21", "198.51.100.22", "198.51.100.23"
				resetDeviceRate(t)
			}

			for _, value := range []string{address, sibling, other} {
				resetDeviceSourceRate(t, value)
				defer resetDeviceSourceRate(t, value)
			}

			for range 10 {
				fixture.request(t, fixture.deviceSourceRequest(t, address), 200)
			}

			// 后续的价格窗口或同一来源的另一种拼写方式无法再预留一个名额
			resetDeviceSourceRate(t, address)
			resetDeviceRate(t)
			assertDeviceError(t, fixture.request(t, fixture.deviceSourceRequest(t, sibling), 429), "temporarily_unavailable")
			status := 200

			if name == "untrusted forwarding" {
				status = 429
			}

			fixture.request(t, fixture.deviceSourceRequest(t, other), status)
			var distinct, malformed int
			err := database.E.DB().QueryRow(`SELECT count(DISTINCT source_hash), count(*) FILTER (WHERE source_hash !~ '^[0-9a-f]{64}$')
    FROM oidc_device_authorisations WHERE client_id=$1`, fixture.client.ID).Scan(&distinct, &malformed)
			expected := 2

			if name == "untrusted forwarding" {
				expected = 1
			}

			if err != nil || distinct != expected || malformed != 0 {
				t.Fatal("source capacity did not retain private canonical buckets", distinct, malformed, err)
			}
		})
	}
}

// TestDeviceSourceCapacitySerialisesItsLastSlot 允许两个并发的源请求中恰好有一个被处理
func TestDeviceSourceCapacitySerialisesItsLastSlot(t *testing.T) {
	base := newBoundaryFixture(t)
	enableDeviceTest(t, true)
	resetDeviceRate(t)
	defer resetDeviceRate(t)
	fixture := newDeviceFixture(t, base.app, &base.key.PublicKey, "source race")

	for range 9 {
		fixture.begin(t)
	}

	// 在保留应用事务锁的情况下，与剩余插槽竞争
	statuses := make(chan int, 2)
	var workers sync.WaitGroup

	for range 2 {
		request := fixture.deviceSourceRequest(t, "203.0.113.21")
		workers.Go(func() {
			response, err := fixture.app.Test(request, fiber.TestConfig{Timeout: 15 * time.Second})

			if err != nil {
				statuses <- 0
				return
			}

			response.Body.Close()
			statuses <- response.StatusCode
		})
	}

	workers.Wait()
	close(statuses)
	wins, limited := 0, 0

	for status := range statuses {
		if status == 200 {
			wins++
		}

		if status == 429 {
			limited++
		}
	}

	if wins != 1 || limited != 1 {
		t.Fatal("concurrent source requests exceeded the pending limit", wins, limited)
	}
}

// TestDeviceSourceCapacityReclaimsInactiveRequests 释放的、过期的、被拒绝的、被批准的以及待替代的待处理名额
func TestDeviceSourceCapacityReclaimsInactiveRequests(t *testing.T) {
	base := newBoundaryFixture(t)
	enableDeviceTest(t, true)

	for _, state := range []string{"expired", "denied", "approved", "application epoch", "policy epoch"} {
		t.Run(state, func(t *testing.T) {
			resetDeviceRate(t)
			fixture := newDeviceFixture(t, base.app, &base.key.PublicKey, state)
			first := fixture.begin(t)

			for range 9 {
				fixture.begin(t)
			}

			assertDeviceError(t, fixture.request(t, fixture.deviceSourceRequest(t, ""), 429), "temporarily_unavailable")
			hash := security.Digest(first["device_code"].(string))

			switch state {
			case "expired":
				deviceTestExec(t, "UPDATE oidc_device_authorisations SET expires_at=now()-interval '1 second' WHERE code_hash=?", hash)
			case "denied", "approved":
				fixture.decide(t, fixture.claim(t, first), state == "approved", 200)
			case "application epoch":
				deviceTestExec(t, "UPDATE oidc_clients SET access_token_seconds=access_token_seconds+1,device_version=device_version+1 WHERE id=?", fixture.client.ID)
			case "policy epoch":
				enableDeviceTest(t, false)
				enableDeviceTest(t, true)
			}

			fixture.begin(t)
		})
	}

	resetDeviceRate(t)
}
