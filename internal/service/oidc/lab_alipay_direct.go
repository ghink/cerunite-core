//go:build locallab

package oidc

import (
	"context"
	"os"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"
	"go.gh.ink/json"
	"xorm.io/xorm"
)

// initDirectAlipay 将本地凭据导入到托管应用程序配置中
func initDirectAlipay(ctx context.Context, engine *xorm.Engine, entry *localLabEntry) error {
	if entry == nil {
		return nil
	}
	if entry.Platform != "alipay" || len(entry.AppID) != 16 || strings.Trim(entry.AppID, "0123456789") != "" ||
		!strings.HasPrefix(entry.ConnectionID, "direct_lab_alipay_") || entry.ClientID == "" ||
		entry.RedirectURI != "http://localhost:4010/real-mini/alipay" {
		return apperrors.WithContext(apperrors.ErrLocalLabConfiguration, "invalid.direct.alipay.fixture")
	}
	return database.Transact(ctx, engine, func(tx *xorm.Session) error {
		// 在导入任何直接平台凭据之前，先准备应用程序
		client, err := prepareDirectAlipayClient(ctx, tx, entry)
		if err != nil {
			return err
		}

		conn := new(identity.Connection)
		found, err := tx.ID(entry.ConnectionID).Get(conn)
		if err != nil {
			return err
		}
		if found && conn.AccessMode == "direct" {
			return nil
		}
		if !found || conn.AccessMode != "direct" {
			if err = importDirectAlipayConnection(ctx, tx, entry, client, found); err != nil {
				return err
			}
		}

		return setLocalApplicationType(tx, entry.ClientID, "alipay_mini")
	})
}

// prepareDirectAlipayClient 创建独立的公共应用或验证其现有的测试数据
func prepareDirectAlipayClient(ctx context.Context, tx *xorm.Session, entry *localLabEntry) (*model.Client, error) {
	client := &model.Client{
		ID: entry.ClientID, Name: "支付宝真实登录联调", Kind: "public", ApplicationType: "alipay_mini",
		Redirects: []string{entry.RedirectURI}, AllowedScopes: []string{"openid", "profile", "offline_access"},
		Description: "本机 RSA2 直连支付宝官方换码；不模拟平台身份",
	}
	if err := registerLocalClient(ctx, tx, client, nil); err != nil {
		return nil, err
	}

	return client, nil
}

// importDirectAlipayConnection 签署配置的平台凭据并持久化其连接
func importDirectAlipayConnection(ctx context.Context, tx *xorm.Session, entry *localLabEntry, client *model.Client, found bool) error {
	raw, e := os.ReadFile("/run/cerunite-alipay-direct.json")
	if e != nil {
		return apperrors.WithContext(apperrors.ErrLocalLabConfiguration, "direct.alipay.credential.unavailable")
	}
	var private struct {
		AppID      string `json:"app_id"`
		PrivateKey string `json:"private_key"`
		PublicKey  string `json:"alipay_public_key"`
	}
	if json.Unmarshal(raw, &private) != nil || private.AppID != entry.AppID {
		return apperrors.WithContext(apperrors.ErrLocalLabConfiguration, "invalid.direct.alipay.credential")
	}
	if _, e = identity.NewAlipayPlatform(private.AppID, []byte(private.PrivateKey), []byte(private.PublicKey)); e != nil {
		return apperrors.WithContext(apperrors.ErrLocalLabConfiguration, "invalid.direct.alipay.key.pair")
	}

	// 密封并持久化与其测试数据审计记录的直接连接
	now := time.Now().UTC()
	conn := &identity.Connection{
		ID: entry.ConnectionID, Platform: "alipay", ClientID: entry.ClientID, AppID: entry.AppID, ComponentAppID: entry.AppID,
		AccessMode: "direct", Name: "支付宝真实登录 · 本机测试", Status: "active", AuthorityEpoch: 1, AuthorisedAt: &now, UpdatedAt: now,
	}
	conn.SealedCredentials, e = identity.SealDirect(conn, identity.DirectCredentials{PrivateKey: private.PrivateKey, PublicKey: private.PublicKey})
	if e != nil {
		return e
	}

	if found {
		_, e = tx.ID(conn.ID).Cols("access_mode", "component_app_id", "sealed_credentials").Update(conn)
	} else {
		_, e = tx.Insert(conn)
	}
	if e != nil {
		return e
	}

	if e = repository.WriteAudit(ctx, database.TransactionOf(tx), &model.Audit{
		Actor: "integration-lab.setup", Target: conn.ID, Event: "identity.direct_alipay_fixture", Outcome: "success",
		ClientID: client.ID,
	}); e != nil {
		return e
	}
	return nil
}
