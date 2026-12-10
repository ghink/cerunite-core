package oidc

import (
	"context"
	"crypto/rand"
	"math/big"
	"net/url"
	"slices"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"

	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

const deviceGrant = "urn:ietf:params:oauth:grant-type:device_code"
const deviceAlphabet = "BCDFGHJKLMNPQRSTVWXZ"
const devicePollTolerance = 250 * time.Millisecond

type deviceAuthorisation struct {
	// Proof 保留完整的授权同意验证快照
	Proof          model.AuthenticationProof `xorm:"jsonb 'authentication'"`
	ID             string                    `xorm:"pk 'id'"`
	CodeHash       string                    `xorm:"'code_hash'"`
	UserCodeHash   string                    `xorm:"'user_code_hash'"`
	UserCodeSealed string                    `xorm:"'user_code_sealed'"`
	ClientID       string                    `xorm:"'client_id'"`
	// SourceHash 标识带有密钥的应用程序和网络桶，但不保留其地址
	SourceHash      string   `xorm:"'source_hash'"`
	ClientVersion   int64    `xorm:"'client_version'"`
	PolicyVersion   int64    `xorm:"'policy_version'"`
	Scopes          []string `xorm:"jsonb 'scopes'"`
	Status          string
	Subject         string
	SubjectStamp    string `xorm:"'subject_stamp'"`
	SourceSessionID string `xorm:"'source_session_id'"`
	// ApprovedAt 当锁定源的身份验证满足授权同意策略时，进行记录
	ApprovedAt       *time.Time `xorm:"timestampz 'approved_at'"`
	AuthTime         *time.Time `xorm:"timestampz 'auth_time'"`
	AMR              []string   `xorm:"jsonb 'amr'"`
	CreatedAt        time.Time  `xorm:"timestampz 'created_at'"`
	ExpiresAt        time.Time  `xorm:"timestampz 'expires_at'"`
	IntervalSeconds  int        `xorm:"'interval_seconds'"`
	NextPollAt       time.Time  `xorm:"timestampz 'next_poll_at'"`
	SessionID        string     `xorm:"'session_id'"`
	SessionExpiresAt *time.Time `xorm:"timestampz 'session_expires_at'"`
}

// TableName 返回数据库表名
func (deviceAuthorisation) TableName() string { return "oidc_device_authorisations" }

type deviceUserSnapshotKey struct{}

type devicePolicy struct {
	Enabled bool
	Version int64
}

// deviceCode 生成一段易于阅读的设备验证代码
func deviceCode() (string, error) {
	b := make([]byte, 8)
	for i := range b {
		n, e := rand.Int(rand.Reader, big.NewInt(int64(len(deviceAlphabet))))
		if e != nil {
			return "", e
		}
		b[i] = deviceAlphabet[n.Int64()]
	}
	return data.StrConcat(string(b[:4]), "-", string(b[4:])), nil
}

// normaliseDeviceCode 验证并规范化设备验证代码
func normaliseDeviceCode(code string) string {
	if len(code) > 20 {
		return ""
	}
	code = strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(code), "-", ""), " ", ""))
	if len(code) != 8 {
		return ""
	}
	for _, c := range code {
		if !strings.ContainsRune(deviceAlphabet, c) {
			return ""
		}
	}
	return code
}

// deviceCodeHash 对规范化的设备验证代码进行哈希处理
func deviceCodeHash(code string) (string, error) {
	return security.MAC(data.StrConcat("device-user-code/v1:", normaliseDeviceCode(code)))
}

// lockDeviceClient 为应用锁定并验证设备授权策略
func lockDeviceClient(tx *xorm.Session, id string) (*model.Client, *devicePolicy, error) {
	var c model.Client
	ok, e := tx.SQL("SELECT * FROM oidc_clients WHERE id=? FOR SHARE", id).Get(&c)
	if e != nil {
		return nil, nil, e
	}
	if !ok || c.Disabled || c.Kind != "public" || !c.AllowDeviceAuthorisation {
		return nil, nil, apperrors.ErrOAuthUnauthorisedClient
	}
	var p devicePolicy
	ok, e = tx.SQL("SELECT enabled,version FROM oidc_device_policy WHERE id=1 FOR SHARE").Get(&p)
	if e != nil {
		return nil, nil, e
	}
	if !ok || !p.Enabled {
		return nil, nil, apperrors.ErrOAuthUnauthorisedClient
	}
	return &c, &p, nil
}

// currentAt 验证在指定数据库时间下，授权信息与锁定策略是否一致
func (d *deviceAuthorisation) currentAt(c *model.Client, p *devicePolicy, now time.Time) bool {
	return d.ClientID == c.ID && d.ClientVersion == c.DeviceVersion && d.PolicyVersion == p.Version && d.ExpiresAt.After(now)
}

// beginDevice 持续一个新的设备码和验证事务
func beginDevice(ctx context.Context, id, address string, scopes []string) (map[string]any, error) {
	var raw, code string
	err := database.Transact(ctx, database.ForContext(ctx), func(tx *xorm.Session) error {
		c, p, e := lockDeviceClient(tx, id)
		if e != nil {
			return e
		}

		if len(scopes) == 0 {
			scopes = []string{"openid"}
		}
		if len(scopes) > 6 || !slices.Contains(scopes, "openid") {
			return apperrors.ErrOAuthInvalidScope
		}
		seen := map[string]bool{}
		for _, s := range scopes {
			if !slices.Contains(c.AllowedScopes, s) || seen[s] {
				return apperrors.ErrOAuthInvalidScope
			}
			seen[s] = true
		}

		// 在同一事务锁下保留应用和源容量
		source, e := deviceSourceKey(id, address)
		if e != nil {
			return e
		}

		// 在创建设备请求之前核对待处理额度，避免并发申请超过上限
		if e = checkDeviceCapacity(tx, c, p, source); e != nil {
			return e
		}

		now, e := database.WallClock(tx)
		if e != nil {
			return e
		}

		var d *deviceAuthorisation
		d, raw, code, e = prepareDeviceAuthorisation(c, p, scopes, now)
		if e != nil {
			return e
		}
		d.SourceHash = source
		if _, e = tx.Insert(d); e != nil {
			return e
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	uri := data.StrConcat(config.Get().URLs.Account, "/device")
	return map[string]any{
		"device_code": raw, "user_code": code, "verification_uri": uri,
		"verification_uri_complete": data.StrConcat(uri, "?user_code=", url.QueryEscape(code)), "expires_in": 600, "interval": 5,
	}, nil
}

// prepareDeviceAuthorisation 生成设备码并加密浏览器验证码
func prepareDeviceAuthorisation(c *model.Client, p *devicePolicy, scopes []string, now time.Time) (*deviceAuthorisation, string, string, error) {
	var e error
	raw, code := security.Token(), ""
	code, e = deviceCode()
	if e != nil {
		return nil, "", "", e
	}
	hash, e := deviceCodeHash(code)
	if e != nil {
		return nil, "", "", e
	}

	// 分别保留设备轮询和用户确认所需的凭据，用途不同的两段流程通过同一笔授权关联
	d := &deviceAuthorisation{
		ID: security.Token(), CodeHash: security.Digest(raw), UserCodeHash: hash, ClientID: c.ID,
		ClientVersion: c.DeviceVersion, PolicyVersion: p.Version, Scopes: scopes, Status: "pending", AMR: []string{},
		CreatedAt: now, ExpiresAt: now.Add(10 * time.Minute), IntervalSeconds: 5,
		NextPollAt: now.Add(5 * time.Second),
	}
	d.UserCodeSealed, e = security.Seal(data.StrConcat("device-user-code/v1:", d.ID, ":", code))
	if e != nil {
		return nil, "", "", e
	}
	return d, raw, code, nil
}

// deviceNeeds 计算设备授权同意所需的身份验证和多因素认证要求
func deviceNeeds(s *model.Session, u *model.User, c *model.Client, now time.Time) (bool, bool) {
	reauth := !auth.RecentAt(s, now) ||
		s != nil && c.MaxSessionAgeSeconds > 0 && now.Sub(s.AuthTime) > time.Duration(c.MaxSessionAgeSeconds)*time.Second ||
		u != nil && u.MustChangePassword
	mfa := (c.RequireMFA || u != nil && u.TOTPSecret != "") && (s == nil || !s.Proof.HasMFA())
	return reauth, mfa
}
