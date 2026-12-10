package identity

import (
	"fmt"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
)

// TestWechatLateRevocationUsesGrantStart 验证微信的延迟撤销功能是否使用授权功能
func TestWechatLateRevocationUsesGrantStart(t *testing.T) {
	identityTestDatabase(t)
	c := wechatFixture(t)
	now := time.Now().UTC().Truncate(time.Second)
	if _, err := database.E.Exec("INSERT INTO oidc_clients(id,name,kind) VALUES('mini','Mini','public')"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.E.Exec(
		`INSERT INTO platform_connections(id,platform,component_app_id,client_id,name,app_id,status,sealed_credentials,grant_started_at,authorised_at)
VALUES('late-connection','wechat',?,'mini','Late','wxcustomer','active','encrypted-grant',?,?)`,
		c.appID, now.Add(-time.Minute), now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	// 撤销早于取消的授权，当授权意图早于取消时
	plain := fmt.Sprintf(
		"<xml><AppId>%s</AppId><CreateTime>%d</CreateTime><InfoType>unauthorized</InfoType><AuthorizerAppid>wxcustomer</AuthorizerAppid></xml>",
		c.appID, now.Unix())
	query, raw := encryptedWechat(t, c, plain, c.appID, now)
	event, err := c.VerifyEvent(query, raw, now)

	if err != nil {
		t.Fatal(err)
	}
	if err := c.StoreVerifiedEvent(t.Context(), database.E.DB().DB, event, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	var status string
	if err := database.E.DB().DB.QueryRow("SELECT status FROM platform_connections WHERE id='late-connection'").Scan(&status); err != nil || status != "revoked" {
		t.Fatal("late revocation was ignored", err)
	}
}
