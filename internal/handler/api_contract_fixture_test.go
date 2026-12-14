package handler

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/service/events"
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"
	"git.ghink.net/ghink/cerunite-core/internal/service/media"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// contractPublicAddress 实例发布的地址，该地址需要平台凭据来确保安全性
const contractPublicAddress = "https://api.example.test"

// contractAccount 描述了契约探针所依赖的种子管理员
type contractAccount struct {
	// UID 标识账号
	UID string `json:"uid"`
	// Phone 保留登录的电话号码
	Phone string `json:"phone"`
	// Password 持有测试数据密码，如果没有密码，则不使用该账号
	Password string `json:"password"`
	// TOTPSecret 持有已注册认证器的秘密
	TOTPSecret string `json:"totp_secret"`
	// Cookies 保存两个受众的会话 Cookie
	Cookies string `json:"cookies"`
	// AccountCSRF 持有该账号会话的请求令牌
	AccountCSRF string `json:"account_csrf"`
	// AdminCSRF 持有管理员会话的请求令牌
	AdminCSRF string `json:"admin_csrf"`
}

// contractHoldings 验证账号所持有的内容，只有外部流程才能创建这些内容
type contractHoldings struct {
	// UID 标识账号
	UID string `json:"uid"`
	// Passkey 标识已注册的通行密钥
	Passkey string `json:"passkey"`
	// Identity 标识一个链接的平台身份
	Identity string `json:"identity"`
	// Session 在另一台设备上识别会话
	Session string `json:"session"`
	// Application 标识账号已授权访问的应用
	Application string `json:"application"`
	// Contact 持有账号用于登录的地址
	Contact string `json:"contact"`
}

// contractFixture 描述与契约查询相关的独立实例
type contractFixture struct {
	// Origin 定位实例的回环监听器
	Origin string `json:"origin"`
	// Application 标识被种子化的公共应用
	Application string `json:"application"`
	// Administrator 持有操作控制台的账号
	Administrator contractAccount `json:"administrator"`
	// Passwordless 通过发送代码来验证身份的管理员
	Passwordless contractAccount `json:"passwordless"`
	// Own 持有管理员账号的身份信息
	Own contractHoldings `json:"own"`
	// Subject 指定被管理员删除的托管账号所持有的内容
	Subject contractHoldings `json:"subject"`
	// DynamicApplication 根据元数据文档识别出的应用
	DynamicApplication string `json:"dynamic_application"`
}

// contractInbox 收集实例通过本地中继传递的数据
type contractInbox struct {
	mu       sync.Mutex
	messages []string
	read     int
}

// collect 存储所有包含内容的投递信息，直到中继关闭
func (inbox *contractInbox) collect(delivered <-chan string) {
	for message := range delivered {
		// 一条没有代码的文本消息是一种通知，这是人们不会输入的
		if message == "" {
			continue
		}

		inbox.mu.Lock()
		inbox.messages = append(inbox.messages, message)
		inbox.mu.Unlock()
	}
}

// take 移除包含文本的最旧未读投递内容，以及其之前的投递记录
func (inbox *contractInbox) take(containing string) (string, bool) {
	inbox.mu.Lock()
	defer inbox.mu.Unlock()

	for index := inbox.read; index < len(inbox.messages); index++ {
		if strings.Contains(inbox.messages[index], containing) {
			inbox.read = index + 1
			return inbox.messages[index], true
		}
	}

	return "", false
}

// next 返回包含文本的最旧的未读投递记录，同时短暂等待新的投递记录到达
func (inbox *contractInbox) next(containing string) (string, bool) {
	deadline := time.Now().Add(3 * time.Second)

	for time.Now().Before(deadline) {
		if message, found := inbox.take(containing); found {
			return message, true
		}

		time.Sleep(20 * time.Millisecond)
	}

	return "", false
}

// authenticatorSecret 以注册信息的形式生成认证器的密钥
func authenticatorSecret(t *testing.T) string {
	t.Helper()
	raw := make([]byte, 20)

	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}

	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
}

// seedContractAdministrator 通过电话号码、认证器、可选密码以及每个受众的会话来创建一个管理员
func seedContractAdministrator(t *testing.T, phone, email, password string) (contractAccount, string) {
	t.Helper()
	account := contractAccount{UID: security.UID(), Phone: phone, Password: password, TOTPSecret: authenticatorSecret(t)}
	sealed, err := security.Seal(account.TOTPSecret)

	if err != nil {
		t.Fatal(err)
	}

	user := &model.User{
		ID: security.UUID(), UID: account.UID, Phone: &account.Phone, Email: &email, TOTPSecret: sealed,
		DisplayName: "Contract probe", Admin: true,
	}

	// 一个没有密码的账号通过发送代码给一个联系人来验证其身份
	if password != "" {
		if user.PasswordHash, err = security.HashPassword(password); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := database.E.Insert(user); err != nil {
		t.Fatal(err)
	}

	primary := model.FactorPassword

	if password == "" {
		primary = model.FactorSMSCode
	}

	// 从每个受众的登录浏览器开始进行探测
	var cookies strings.Builder
	for _, audience := range []string{"account", "admin"} {
		raw, csrf := security.Token(), security.Token()
		insertContractSession(t, user.ID, audience, primary, security.Token(), raw, csrf)
		fmt.Fprintf(&cookies, "%s=%s; ", auth.CookieName(audience), raw)

		if audience == "admin" {
			account.AdminCSRF = csrf
		} else {
			account.AccountCSRF = csrf
		}
	}

	account.Cookies = cookies.String()
	return account, user.ID
}

// insertContractSession 存储一个使用验证因素和认证器进行认证的会话
func insertContractSession(t *testing.T, userID, audience string, primary model.AuthenticationFactor, id, raw, csrf string) {
	t.Helper()
	session := &model.Session{
		Proof:     model.AuthenticationProof{Version: 1, Primary: primary, Second: model.FactorTOTP},
		ID:        id,
		UserID:    userID,
		TokenHash: security.Digest(raw),
		CSRF:      csrf,
		Audience:  audience,
		MFA:       true,
		AuthTime:  time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	}

	if _, err := database.E.Insert(session); err != nil {
		t.Fatal(err)
	}
}

// seedContractHoldings 为账号提供一个通行密钥、平台身份、第二个会话以及授权给一个应用
func seedContractHoldings(t *testing.T, userID, uid, application string) contractHoldings {
	t.Helper()
	holdings := contractHoldings{UID: uid, Passkey: security.Token(), Identity: security.Token(), Session: security.Token(), Application: application}
	records := []any{
		&model.Credential{ID: holdings.Passkey, UserID: userID, Name: "Contract key", Data: "{}"},
		&identity.AccountIdentity{
			ID: holdings.Identity, UserID: userID, Platform: "wechat", AppID: data.StrConcat("contract-", uid),
			SubjectKind: "openid", SubjectHash: security.Digest(uid),
		},
	}

	for _, record := range records {
		if _, err := database.E.Insert(record); err != nil {
			t.Fatal(err)
		}
	}

	insertContractSession(t, userID, "account", model.FactorPassword, holdings.Session, security.Token(), security.Token())

	if _, err := database.E.Exec("INSERT INTO consents(user_id,client_id,scopes) VALUES(?,?,?::jsonb)", userID, application, `["openid"]`); err != nil {
		t.Fatal(err)
	}

	return holdings
}

// seedContractSubject 使用认证器创建一个受管理的账号，该账号由管理员删除
func seedContractSubject(t *testing.T, application string) contractHoldings {
	t.Helper()
	sealed, err := security.Seal(authenticatorSecret(t))

	if err != nil {
		t.Fatal(err)
	}

	email := "contract-subject@example.test"
	user := &model.User{ID: security.UUID(), UID: security.UID(), Email: &email, TOTPSecret: sealed, DisplayName: "Contract subject"}

	if _, err := database.E.Insert(user); err != nil {
		t.Fatal(err)
	}

	holdings := seedContractHoldings(t, user.ID, user.UID, application)
	holdings.Contact = email
	return holdings
}

// seedExpiredDiscovery 记录已发现的、元数据已过期的应用，管理员可以删除该应用
func seedExpiredDiscovery(t *testing.T, base *boundaryFixture) string {
	t.Helper()
	discovered := newMetadataFixture(t, base.app, &base.key.PublicKey, "contract")
	metadataTestExec(t, "UPDATE oidc_client_metadata SET expires_at=now()-interval '1 hour' WHERE client_id=?", discovered.id)
	return discovered.reference
}

// useContractStorage 为实例提供一个媒体目录以及该部署拥有的安全公共地址
func useContractStorage(t *testing.T) {
	t.Helper()
	settings := config.Get()
	directory, address := settings.Media.Directory, settings.URLs.API
	settings.Media.Directory, settings.URLs.API = t.TempDir(), contractPublicAddress
	t.Cleanup(func() { settings.Media.Directory, settings.URLs.API = directory, address })

	if err := media.Init(); err != nil {
		t.Fatal(err)
	}
}

// contractBridge 将实例暴露在一个回环监听器上，并附带其传递的编码和消息
func contractBridge(t *testing.T, app *fiber.App, codes, mail *contractInbox) *httptest.Server {
	t.Helper()
	instance := browserSDKBridge(t, app)
	mux := http.NewServeMux()

	// 就像一个人阅读短信一样，这个工具会逐条读取传来的代码
	mux.HandleFunc("/fixture/code", func(w http.ResponseWriter, _ *http.Request) {
		writeDelivery(w, codes, "", "code")
	})

	// 该探针读取它期望在此处收到的消息，就像一个人从收件箱中找到它一样
	mux.HandleFunc("/fixture/mail", func(w http.ResponseWriter, r *http.Request) {
		sendQueuedMessages(t, r)
		writeDelivery(w, mail, r.URL.Query().Get("containing"), "message")
	})

	// 一个人会等待一个联系人的重新发送间隔；而探测器会结束这个间隔
	mux.HandleFunc("/fixture/cooldown", func(w http.ResponseWriter, r *http.Request) {
		clearDeliveryCooldown(t, r.URL.Query().Get("identifier"))
		w.WriteHeader(http.StatusNoContent)
	})

	// 调度器未运行，因此探针请求一轮事件交付
	mux.HandleFunc("/fixture/deliveries", func(w http.ResponseWriter, r *http.Request) {
		if err := events.DrainWebhooks(r.Context()); err != nil {
			t.Error("event deliveries were not processed", err)
		}

		w.WriteHeader(http.StatusNoContent)
	})

	mux.Handle("/", instance.Config.Handler)
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server
}

// sendQueuedMessages 处理并发送已接受的链接请求和排队中的消息，该操作由调度器在运行中的实例上执行
func sendQueuedMessages(t *testing.T, r *http.Request) {
	if err := auth.DrainLinkRequests(r.Context()); err != nil {
		t.Error("link requests were not dispatched", err)
	}

	if err := events.DrainMessages(r.Context()); err != nil {
		t.Error("queued messages were not sent", err)
	}
}

// writeDelivery 根据给定的成员名称，返回包含文本的最旧未读投递记录
func writeDelivery(w http.ResponseWriter, inbox *contractInbox, containing, member string) {
	delivery, found := inbox.next(containing)

	if !found {
		http.Error(w, "nothing was delivered", http.StatusNotFound)
		return
	}

	_ = json.NewEncoder(w).Encode(map[string]string{member: delivery})
}
