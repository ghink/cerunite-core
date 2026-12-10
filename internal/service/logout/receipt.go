// Package logout 在会话注销后实现浏览器导航
package logout

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"strings"
	"time"

	"xorm.io/xorm"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/protocol/redirect"

	"go.gh.ink/json"
	"go.gh.ink/toolbox/data"
	"xorm.io/builder"
)

const pageSize = 20

// Origin 为前端通道注销匹配的标准化地址来源进行规范处理
func Origin(raw string) string {
	origin, _ := redirect.Origin(raw)
	return origin
}

// ValidFrontURI 验证已注册的前向通道注销地址
func ValidFrontURI(raw string, redirects []string) bool {
	if raw == "" {
		return true
	}
	u, err := url.Parse(raw)
	if err != nil || strings.Contains(raw, "#") || strings.ContainsAny(raw, "\r\n*") || len(raw) > 2048 || u.User != nil {
		return false
	}
	q, err := url.ParseQuery(u.RawQuery)

	// 预留颁发方和会话标识参数供服务端填写，再校验回调所属来源
	if err != nil || q.Has("iss") || q.Has("sid") {
		return false
	}

	origin := Origin(raw)
	if origin == "" {
		return false
	}
	for _, r := range redirects {
		if Origin(r) == origin {
			return true
		}
	}
	return false
}

// CallbackMatches 将注销回调与已注册的返回地址进行匹配
func CallbackMatches(raw string, registered []string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Fragment != "" {
		return false
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(q["state"]) > 1 {
		return false
	}
	// 将存储的查询与返回地址中的固定字段进行比较
	q.Del("state")

	for _, r := range registered {
		v, e := url.Parse(r)
		if e != nil || !sameCallbackLocation(u, v) {
			continue
		}
		p, e := url.ParseQuery(v.RawQuery)
		if e != nil {
			continue
		}
		if p.Encode() == q.Encode() {
			return true
		}
	}
	return false
}

// sameCallbackLocation 比较回调路径及其网络来源或原生方案，并管理主机
func sameCallbackLocation(candidate, registered *url.URL) bool {
	if candidate.EscapedPath() != registered.EscapedPath() || candidate.Fragment != registered.Fragment {
		return false
	}

	if origin := Origin(candidate.String()); origin != "" {
		return origin == Origin(registered.String())
	}

	candidateLocation, registeredLocation := *candidate, *registered
	candidateLocation.RawQuery, registeredLocation.RawQuery = "", ""
	return candidate.Scheme != "http" && candidate.Scheme != "https" &&
		redirect.Valid(candidateLocation.String(), true, false) && redirect.Valid(registeredLocation.String(), true, false) &&
		candidate.Scheme == registered.Scheme && candidate.Host == registered.Host
}

// insertReceipt 仅为当前已注册的前向通道目的地排队处理导航回执
const insertReceipt = `INSERT INTO oidc_logout_receipts(hash,binding_hash,subject,session_id,started_at,ended_before,return_url,return_client,locale,expires_at)
 SELECT $1,$2,$3,$4,to_timestamp(0),clock_timestamp(),$5,$6,$7,clock_timestamp()+interval '90 seconds'
 WHERE EXISTS(SELECT 1 FROM oidc_rp_sessions r JOIN oidc_clients c ON c.id=r.client_id
  WHERE r.subject=$3 AND r.session_id=$4 AND r.ended_at IS NOT NULL
   AND r.frontchannel_uri<>'' AND r.frontchannel_uri=c.frontchannel_logout_uri
   AND r.frontchannel_version=c.frontchannel_logout_version AND r.expires_at>clock_timestamp())`

// Queue 为已提交的依赖方会话更改排队处理浏览器注销记录
func Queue(ctx context.Context, tx database.Transaction, subject, source, binding, locale, next, client string) (string, error) {
	if binding == "" {
		return "", nil
	}
	if len(next) > 8192 {
		return "", apperrors.ErrLogoutURLLength
	}

	ticket := security.Token()
	result, err := tx.ExecContext(ctx, insertReceipt, security.Digest(ticket), binding, subject, source, next, client, locale)
	if err != nil {
		return "", err
	}

	// 只有回执实际入库才向浏览器发出票据，未写入时结束这次交付
	n, err := result.RowsAffected()
	if err != nil {
		return "", err
	}
	if n == 0 {
		ticket = ""
	}
	if ticket == "" {
		return "", nil
	}
	return data.StrConcat(config.Get().URLs.API, "/logout/complete?ticket=", ticket), nil
}

// receipt 将浏览器票据绑定到一组已结束的依赖方会话中
type receipt struct {
	// Subject 标识会话结束的账号
	Subject string
	// Session 标识源账号会话
	Session string
	// Cursor 从上一页中识别最后一个目标
	Cursor string
	// Return 持有请求的最终回调地址
	Return string
	// Client 标识注册了回调的应用程序
	Client string
	// Locale 选择完成页面语言
	Locale string
	// Since 限制最早包含的会话结束时间
	Since time.Time
	// Until 限制最新的包含会话结束时间
	Until time.Time
}

// target 标识一个前端通道通知及其已验证的来源
type target struct {
	// URL 包含带有签发方和会话参数的通知地址
	URL string
	// Origin 限制预期的通知响应来源
	Origin string
}

// page 包含一批有限量的前端通知
type page struct {
	// Targets 列出此页面的通知框架
	Targets []target
	// Next 指向下一个回执或最终回调
	Next string
	// Final 包含已验证的完成回调
	Final string
	// Locale 选择完成页面语言
	Locale string
}

// returnURL 验证并构建注销返回地址
func returnURL(ctx context.Context, tx database.Transaction, r receipt) (string, error) {
	fallback := data.StrConcat(config.Get().URLs.Account, "/login")
	if CallbackMatches(r.Return, []string{fallback}) {
		return r.Return, nil
	}
	if r.Client == "" {
		return fallback, nil
	}

	var raw string
	var disabled bool
	query := builder.Postgres().Select("logout_redirects::text", "disabled").From("oidc_clients").Where(builder.Eq{"id": r.Client})
	err := database.ScanBuilder(ctx, tx, query, &raw, &disabled)
	if errors.Is(err, sql.ErrNoRows) {
		return fallback, nil
	}
	if err != nil {
		return "", err
	}
	var registered []string

	// 只有仍启用的客户端及其登记的返回地址通过核对，才离开默认登录页
	if !disabled && json.Unmarshal([]byte(raw), &registered) == nil && CallbackMatches(r.Return, registered) {
		return r.Return, nil
	}
	return fallback, nil
}

// consume 消费一个注销回执并准备下一个有界通知页面
func consume(ctx context.Context, engine *xorm.Engine, ticket, binding string) (page, error) {
	var result page
	if len(ticket) != 43 || len(binding) != 64 {
		return result, sql.ErrNoRows
	}

	// 回调中的数据库步骤共用同一事务，返回错误时整笔操作回滚
	err := database.TransactSQL(ctx, engine.DB().DB, nil, func(tx database.Transaction) error {
		return consumePage(ctx, tx, ticket, binding, &result)
	})
	return result, err
}

// consumePage 锁定回执并计算同一事务中的下一个通知页面
func consumePage(ctx context.Context, tx database.Transaction, ticket, binding string, p *page) error {
	r := receipt{}

	// 在事务内消费绑定到浏览器的一次性回执，再决定返回最终地址还是生成下一页回执
	err := tx.QueryRowContext(ctx, `DELETE FROM oidc_logout_receipts WHERE hash=$1 AND binding_hash=$2 AND expires_at>clock_timestamp()
 RETURNING subject,session_id,cursor_sid,return_url,return_client,locale,started_at,ended_before`, security.Digest(ticket), binding).
		Scan(&r.Subject, &r.Session, &r.Cursor, &r.Return, &r.Client, &r.Locale, &r.Since, &r.Until)
	if err != nil {
		return err
	}
	cursor, more, err := readReceiptTargets(ctx, tx, r, p)
	if err != nil {
		return err
	}
	p.Final, err = returnURL(ctx, tx, r)
	if err != nil {
		return err
	}

	p.Next, p.Locale = p.Final, r.Locale
	if more {
		p.Next, err = continueReceipt(ctx, tx, r, binding, cursor)
	}
	return err
}
