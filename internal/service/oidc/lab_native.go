//go:build locallab

package oidc

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"
	"go.gh.ink/json"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// localLabEntry 标识一个本地平台测试数据
type localLabEntry struct {
	Platform     string `json:"platform"`
	ClientID     string `json:"client_id"`
	ConnectionID string `json:"connection_id"`
	AppID        string `json:"app_id"`
	RedirectURI  string `json:"redirect_uri"`
}

// localLabConfig 携带测试数据、绑定和签名密钥
type localLabConfig struct {
	Key          string          `json:"key"`
	Entries      []localLabEntry `json:"entries"`
	DirectWechat *localLabEntry  `json:"direct_wechat,omitempty"`
	DirectAlipay *localLabEntry  `json:"direct_alipay,omitempty"`
}

// InitLocalLab 初始化独立的本地登录测试数据，并交换处理机制
func InitLocalLab(ctx context.Context, engine *xorm.Engine) error {
	cfg := config.Get()
	if !cfg.Development || cfg.URLs.API != "http://localhost:8080" || cfg.URLs.Account != "http://localhost:3000" {
		return apperrors.WithContext(apperrors.ErrLocalLabConfiguration, "lab.configure.origins")
	}

	// 加载并验证隔离的模拟配置
	raw, err := os.ReadFile("/run/cerunite-local-native.json")
	if err != nil {
		return apperrors.WithContext(apperrors.ErrLocalLabConfiguration, "local.integration.configuration.unavailable")
	}
	var lab localLabConfig
	if json.Unmarshal(raw, &lab) != nil || len(lab.Entries) != 2 {
		return apperrors.WithContext(apperrors.ErrLocalLabConfiguration, "invalid.local.integration.configuration")
	}
	key, err := base64.RawURLEncoding.DecodeString(lab.Key)
	if err != nil || len(key) != 32 {
		return apperrors.WithContext(apperrors.ErrLocalLabConfiguration, "invalid.local.integration.key")
	}

	// 安装测试数据中的凭据，并模拟平台交互
	entries, err := seedLocalLab(ctx, engine, lab)
	if err != nil {
		return err
	}
	installLocalExchange(entries, key)
	fmt.Fprintln(os.Stderr, "LOCAL INTEGRATION BUILD: simulated platform identities; real demo accounts and OIDC")
	if err := initDirectWechat(ctx, engine, lab.DirectWechat); err != nil {
		return err
	}
	return initDirectAlipay(ctx, engine, lab.DirectAlipay)
}

// seedLocalLab 注册隔离的应用程序和平台模拟测试数据
func seedLocalLab(ctx context.Context, engine *xorm.Engine, lab localLabConfig) (map[string]localLabEntry, error) {
	entries := map[string]localLabEntry{}
	err := database.Transact(ctx, engine, func(tx *xorm.Session) error {
		// 验证并一起为隔离的提供程序条目进行初始化
		for _, entry := range lab.Entries {
			if (entry.Platform != "wechat" && entry.Platform != "alipay") || entry.AppID != data.StrConcat("local_lab_", entry.Platform) ||
				entry.RedirectURI != data.StrConcat("http://localhost:4010/local-mini/", entry.Platform) ||
				!strings.HasPrefix(entry.ConnectionID, "local_lab_") || entry.ClientID == "" {
				return apperrors.WithContext(apperrors.ErrLocalLabConfiguration, "invalid.local.integration.entry")
			}
			if _, duplicate := entries[entry.Platform]; duplicate {
				return apperrors.WithContext(apperrors.ErrLocalLabConfiguration, "duplicate.local.integration.platform")
			}

			entries[entry.Platform] = entry
			if err := seedLocalEntry(ctx, tx, entry); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return entries, nil
}

// seedLocalEntry 将模拟应用和平台连接写入同一事务
func seedLocalEntry(ctx context.Context, tx *xorm.Session, entry localLabEntry) error {
	if err := seedLocalClient(ctx, tx, entry); err != nil {
		return err
	}
	return seedLocalConnection(ctx, tx, entry)
}

// seedLocalClient 登记模拟平台使用的公开应用
func seedLocalClient(ctx context.Context, tx *xorm.Session, entry localLabEntry) error {
	client := &model.Client{
		ID: entry.ClientID, Name: data.StrConcat("本地联调 · ", entry.Platform), Kind: "public",
		Redirects: []string{entry.RedirectURI}, AllowedScopes: []string{"openid", "profile", "offline_access"},
		Description: "仅用于本机模拟平台身份，账号与验证使用真实 demo",
	}
	return registerLocalClient(ctx, tx, client, nil)
}

// RegisterLocalWebClient 登记本地浏览器回调应用，并在同一事务中处理创建审计的订阅
func RegisterLocalWebClient(ctx context.Context, engine *xorm.Engine, id string) error {
	suffix, ok := strings.CutPrefix(id, "cu_")
	if !ok || len(suffix) != 12 || strings.Trim(suffix, "abcdefghijklmnopqrstuvwxyz0123456789") != "" {
		return apperrors.ErrLocalLabConfiguration
	}
	client := &model.Client{
		ID: id, Name: "Cerunite 联调实验室", Kind: "public", Description: "integration-lab 本地测试应用",
		Redirects: []string{"http://localhost:4010/callback"}, LogoutRedirects: []string{"http://localhost:4010/logged-out"},
		AllowedScopes: []string{"openid", "profile", "offline_access"},
	}
	return database.Transact(ctx, engine, func(tx *xorm.Session) error {
		return registerLocalClient(ctx, tx, client, map[string]any{"source": "local-integration-fixture"})
	})
}

// registerLocalClient 只在首次创建时记录审计，重复运行时核对已有应用的归属
func registerLocalClient(ctx context.Context, tx *xorm.Session, client *model.Client, details map[string]any) error {
	if err := database.LockResource(tx, data.StrConcat("lab.client/", client.ID)); err != nil {
		return err
	}
	var current model.Client
	found, err := tx.Table("oidc_clients").Cols("name", "kind", "dynamic").Where("id=?", client.ID).
		ForUpdate().Get(&current)
	if err != nil {
		return err
	}
	if found {
		if current.Dynamic || current.Kind != client.Kind || current.Name != client.Name {
			return apperrors.WithContext(apperrors.ErrLocalLabConfiguration, "local.client.fixture.collision")
		}
		return nil
	}

	if _, err := tx.Insert(client); err != nil {
		return err
	}
	return repository.WriteAudit(ctx, database.TransactionOf(tx), &model.Audit{
		Actor: "integration-lab.setup", Target: client.ID, Event: "client.create", ClientID: client.ID, Details: details,
	})
}

// setLocalApplicationType 更新联调应用的平台类型，只有实际变更才推进授权版本
func setLocalApplicationType(tx *xorm.Session, clientID, category string) error {
	_, err := tx.Table("oidc_clients").
		Where("id=? AND NOT dynamic AND application_type<>?", clientID, category).
		Incr("revision").Incr("device_version").
		Update(map[string]any{"application_type": category})
	return err
}

// seedLocalConnection 维持模拟的提供方授权
func seedLocalConnection(ctx context.Context, tx *xorm.Session, entry localLabEntry) error {
	now := time.Now().UTC()
	conn := &identity.Connection{
		ID: entry.ConnectionID, Platform: entry.Platform, ClientID: entry.ClientID, AppID: entry.AppID,
		ComponentAppID: "local_lab_component", Name: data.StrConcat("本地模拟 · ", entry.Platform), Status: "active",
		AuthorityEpoch: 1, AuthorisedAt: &now, UpdatedAt: now,
	}

	// 准备模拟的提供方凭据以供存储
	grant := &identity.CustomerGrant{AppID: entry.AppID}
	if entry.Platform == "wechat" {
		grant.Wechat = &identity.WechatGrant{
			AppID: entry.AppID, AccessToken: "local-only-no-platform-access", RefreshToken: "local-only-no-platform-access",
			ExpiresAt: now.Add(365 * 24 * time.Hour),
		}
	} else {
		grant.Alipay = &identity.AlipayGrant{AppID: entry.AppID, Token: "local-only-no-platform-access", RefreshToken: "local-only-no-platform-access"}
	}
	sealed, e := identity.SealConnectionGrant(conn, grant)
	if e != nil {
		return e
	}

	// 插入模拟连接或验证现有的测试数据权限
	conn.SealedCredentials = sealed
	exists, e := tx.ID(conn.ID).Exist(new(identity.Connection))
	if e != nil {
		return e
	}
	if !exists {
		if _, e = tx.Insert(conn); e != nil {
			return e
		}
		if e = repository.WriteAudit(ctx, database.TransactionOf(tx), &model.Audit{
			Actor: "integration-lab.setup", Target: conn.ID, Event: "identity.local_fixture", Outcome: "success", ClientID: entry.ClientID,
		}); e != nil {
			return e
		}
	} else {

		// 检查现有的测试数据是否属于这个模拟应用
		current := new(identity.Connection)
		if _, e = tx.ID(conn.ID).Get(current); e != nil {
			return e
		}
		if current.Platform != conn.Platform || current.AppID != conn.AppID || current.ClientID != conn.ClientID || current.ComponentAppID != conn.ComponentAppID {
			return apperrors.WithContext(apperrors.ErrLocalLabConfiguration, "local.connection.fixture.collision")
		}
	}
	return nil
}

// installLocalExchange 安装已签名的本地平台代码验证
func installLocalExchange(entries map[string]localLabEntry, key []byte) {
	upstream := nativeExchange
	nativeExchange = func(ctx context.Context, conn *identity.Connection, code string) (*identity.MiniProgramIdentity, error) {
		entry, local := entries[conn.Platform]
		if !local || conn.ID != entry.ConnectionID {
			return upstream(ctx, conn, code)
		}
		if conn.AppID != entry.AppID || conn.ClientID != entry.ClientID || conn.ComponentAppID != "local_lab_component" {
			return nil, apperrors.ErrPlatformRejected
		}

		return verifyLocalExchange(entry, key, code)
	}
}

// verifyLocalExchange 在投影平台身份之前，验证一个已签名的模拟代码
func verifyLocalExchange(entry localLabEntry, key []byte, code string) (*identity.MiniProgramIdentity, error) {
	parts := strings.Split(code, ".")
	if len(parts) != 3 || parts[0] != "local1" {
		return nil, apperrors.ErrPlatformRejected
	}
	signature, e := base64.RawURLEncoding.DecodeString(parts[2])
	if e != nil {
		return nil, apperrors.ErrPlatformRejected
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(strings.Join([]string{parts[0], parts[1]}, ".")))
	if !hmac.Equal(signature, mac.Sum(nil)) {
		return nil, apperrors.ErrPlatformRejected
	}
	payload, e := base64.RawURLEncoding.DecodeString(parts[1])
	if e != nil {
		return nil, apperrors.ErrPlatformRejected
	}

	// 验证已签名的平台身份及其短暂的新鲜窗口期
	var proof struct {
		Platform     string `json:"platform"`
		ConnectionID string `json:"connection_id"`
		Subject      string `json:"subject"`
		Nonce        string `json:"nonce"`
		Expires      int64  `json:"expires"`
	}
	if json.Unmarshal(payload, &proof) != nil || proof.Platform != entry.Platform || proof.ConnectionID != entry.ConnectionID ||
		(proof.Subject != "device-a" && proof.Subject != "device-b" && proof.Subject != "device-c") || len(proof.Nonce) != 43 ||
		proof.Expires <= time.Now().Unix() || proof.Expires > time.Now().Add(time.Minute).Unix() {
		return nil, apperrors.ErrPlatformRejected
	}
	return &identity.MiniProgramIdentity{
		AppSubject: identity.Subject{Platform: entry.Platform, Namespace: entry.AppID, Kind: "openid", Value: data.StrConcat("local-", proof.Subject)},
	}, nil
}
