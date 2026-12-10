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

// initDirectWechat 将本地凭据导入到托管应用程序配置中
func initDirectWechat(ctx context.Context, engine *xorm.Engine, entry *localLabEntry) error {
	if entry == nil {
		return nil
	}
	if entry.Platform != "wechat" || len(entry.AppID) != 18 || !strings.HasPrefix(entry.AppID, "wx") ||
		!strings.HasPrefix(entry.ConnectionID, "direct_lab_wechat_") || entry.ClientID == "" ||
		entry.RedirectURI != "http://localhost:4010/real-mini/wechat" {
		return apperrors.WithContext(apperrors.ErrLocalLabConfiguration, "invalid.direct.wechat.fixture")
	}
	return database.Transact(ctx, engine, func(tx *xorm.Session) error {
		// 在导入任何直接平台凭据之前，先准备应用程序
		client, err := prepareDirectWechatClient(ctx, tx, entry)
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
			if err = importDirectWechatConnection(ctx, tx, entry, client, found); err != nil {
				return err
			}
		}

		return setLocalApplicationType(tx, entry.ClientID, "wechat_mini")
	})
}

// prepareDirectWechatClient 创建独立的公共应用或验证其现有的测试数据
func prepareDirectWechatClient(ctx context.Context, tx *xorm.Session, entry *localLabEntry) (*model.Client, error) {
	client := &model.Client{
		ID: entry.ClientID, Name: "微信真实登录联调", Kind: "public", ApplicationType: "wechat_mini",
		Redirects: []string{entry.RedirectURI}, AllowedScopes: []string{"openid", "profile", "offline_access"},
		Description: "本机 AppSecret 直连微信官方换码；不模拟平台身份",
	}
	if err := registerLocalClient(ctx, tx, client, nil); err != nil {
		return nil, err
	}

	return client, nil
}

// importDirectWechatConnection 签署配置的平台凭据并持久化其连接
func importDirectWechatConnection(ctx context.Context, tx *xorm.Session, entry *localLabEntry, client *model.Client, found bool) error {
	raw, e := os.ReadFile("/run/cerunite-wechat-direct.json")
	if e != nil {
		return apperrors.WithContext(apperrors.ErrLocalLabConfiguration, "direct.wechat.credential.unavailable")
	}
	var private struct {
		AppID  string `json:"app_id"`
		Secret string `json:"app_secret"`
	}
	if json.Unmarshal(raw, &private) != nil || private.AppID != entry.AppID || len(private.Secret) != 32 {
		return apperrors.WithContext(apperrors.ErrLocalLabConfiguration, "invalid.direct.wechat.credential")
	}

	// 密封并持久化与其测试数据审计记录的直接连接
	now := time.Now().UTC()
	conn := &identity.Connection{
		ID: entry.ConnectionID, Platform: "wechat", ClientID: entry.ClientID, AppID: entry.AppID, ComponentAppID: entry.AppID,
		AccessMode: "direct", Name: "微信真实登录 · 本机测试", Status: "active", AuthorityEpoch: 1, AuthorisedAt: &now, UpdatedAt: now,
	}
	conn.SealedCredentials, e = identity.SealDirect(conn, identity.DirectCredentials{AppSecret: private.Secret})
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
		Actor: "integration-lab.setup", Target: conn.ID, Event: "identity.direct_wechat_fixture", Outcome: "success",
		ClientID: client.ID,
	}); e != nil {
		return e
	}
	return nil
}
