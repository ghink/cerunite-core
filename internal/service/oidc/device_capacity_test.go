package oidc

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
)

// TestDeviceFreshnessUsesDatabaseTime 检查应用限制和总体凭证截止日期
func TestDeviceFreshnessUsesDatabaseTime(t *testing.T) {
	now := time.Unix(1700000000, 0)
	session := &model.Session{AuthTime: now.Add(-time.Minute)}
	client := &model.Client{MaxSessionAgeSeconds: 60}
	if reauth, _ := deviceNeeds(session, nil, client, now); reauth {
		t.Fatal("a fresh proof was rejected at the application limit")
	}
	if reauth, _ := deviceNeeds(session, nil, client, now.Add(time.Second)); !reauth {
		t.Fatal("the application limit did not use the supplied time")
	}
	client.MaxSessionAgeSeconds = 0
	if reauth, _ := deviceNeeds(session, nil, client, session.AuthTime.Add(10*time.Minute)); !reauth {
		t.Fatal("the general proof deadline did not use the supplied time")
	}
}

// TestDeviceSourceKeyNormalisesNetworks 具有相同地址但未共享应用命名空间的组
func TestDeviceSourceKeyNormalisesNetworks(t *testing.T) {
	if err := security.Init(base64.StdEncoding.EncodeToString([]byte(strings.Repeat("c", 32))), 2); err != nil {
		t.Fatal(err)
	}
	for _, addresses := range [][2]string{
		{"192.0.2.21", "::ffff:192.0.2.21"},
		{"2001:db8:21::1", "2001:0db8:0021:0::ffff"},
		{"fe80::1%en0", "fe80::2%en1"},
		{"invalid", ""},
	} {
		key := testutil.Must(deviceSourceKey("client", addresses[0]))
		if len(key) != 64 || key != testutil.Must(deviceSourceKey("client", addresses[1])) || key == testutil.Must(deviceSourceKey("other", addresses[0])) {
			t.Fatal("source key did not preserve its canonical private application boundary")
		}
	}
	if testutil.Must(deviceSourceKey("client", "2001:db8:21::1")) == testutil.Must(deviceSourceKey("client", "2001:db8:22::1")) {
		t.Fatal("independent source networks share pending capacity")
	}
}
