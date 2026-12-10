package installation

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/base32"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"go.gh.ink/toolbox/data"
)

//go:embed setup.html
var setupHTML string

type page struct {
	Stage, Token, Seed, Email, Message, LoginURL string
	Config                                       *config.Config
}

type wizard struct {
	startup *startup
	token   string
	view    *template.Template
	ready   chan *config.Config
	mu      sync.Mutex
	closed  bool
}

// Modes 列出部署配置允许的 PostgreSQL 连接加密模式
func (page) Modes() []string {
	return []string{"verify-full", "verify-ca", "require", "prefer", "allow", "disable"}
}

// wizard 独立于账号应用和公开的 OIDC 签发服务提供安装向导
func (s *startup) wizard(ctx context.Context, cfg *config.Config) (*config.Config, error) {
	view, err := template.New("setup").Parse(setupHTML)
	if err != nil {
		return nil, stateError(err)
	}
	token, err := operatorToken(s.options.Directory)
	if err != nil {
		return nil, err
	}
	w := wizard{startup: s, token: token, view: view, ready: make(chan *config.Config, 1)}

	server := w.server(ctx)
	listener, err := net.Listen("tcp", cfg.Server.Address)
	if err != nil {
		return nil, apperrors.WithContext(err, "installation.listen")
	}
	fmt.Fprintf(s.options.Output, "Setup listener: %s/setup. Operator token file: %s\n",
		listener.Addr(), filepath.Join(s.options.Directory, "setup-token"))
	return w.wait(ctx, server, listener)
}

// server 仅开放安装页面、就绪检查和公开的安装状态查询
func (w *wizard) server(ctx context.Context) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(rw http.ResponseWriter, r *http.Request) { http.Redirect(rw, r, "/setup", http.StatusSeeOther) })
	mux.HandleFunc("GET /setup", func(rw http.ResponseWriter, _ *http.Request) { w.render(rw, 200, page{}) })
	mux.HandleFunc("POST /setup", w.submit)
	mux.HandleFunc("GET /setup/status", func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Access-Control-Allow-Origin", "*")
		rw.Header().Set("Cache-Control", "no-store")
		rw.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(rw, `{"installation_required":true}`)
	})
	mux.HandleFunc("GET /healthz", func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusServiceUnavailable)
	})

	return &http.Server{Handler: http.NewCrossOriginProtection().Handler(mux), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 15 * time.Second, WriteTimeout: 3 * time.Minute, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384,
		BaseContext: func(net.Listener) context.Context { return ctx }}
}

// wait 等待安装成功响应发送完毕后，再将监听端口交给签发服务
func (w *wizard) wait(ctx context.Context, server *http.Server, listener net.Listener) (*config.Config, error) {
	stopped := make(chan error, 1)
	go func() { stopped <- server.Serve(listener) }()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	var cfg *config.Config
	var runErr error
	for cfg == nil && runErr == nil && ctx.Err() == nil {
		select {
		case cfg = <-w.ready:
		case <-ctx.Done():
		case err := <-stopped:
			runErr = apperrors.WithContext(err, "installation.serve")
		case <-ticker.C:
			cfg, runErr = w.resume(ctx)
		}
	}

	// 安装结束或上下文取消后给 HTTP 服务器留出有上限的关闭时间
	deadline, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := server.Shutdown(deadline); err != nil {
		_ = server.Close()
		return nil, err
	}
	if runErr != nil {
		return nil, runErr
	}
	return cfg, ctx.Err()
}

// resume 检测共享存储卷上的其他副本是否已完成安装
func (w *wizard) resume(ctx context.Context) (*config.Config, error) {
	if !w.mu.TryLock() {
		return nil, nil
	}
	defer w.mu.Unlock()
	if w.closed {
		return nil, nil
	}
	_, err := os.Stat(filepath.Join(w.startup.options.Directory, "installed"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, stateError(err)
	}

	// 安装向导重新读取卷上的快照，其他进程已经完成的安装也能在此恢复
	cfg, err := w.startup.read()
	if err != nil {
		return nil, err
	}
	ready, err := w.startup.attempt(ctx, cfg, nil, false)
	if ready != nil {
		w.closed = true
	}
	return ready, err
}

// submit 验证操作员身份后才展示基础设施配置或访问数据库
func (w *wizard) submit(rw http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(rw, r.Body, 16384)
	if err := r.ParseForm(); err != nil {
		w.render(rw, 400, page{Message: "表单内容无效，请重新填写。"})
		return
	}
	token := r.PostForm.Get("token")
	if subtle.ConstantTimeCompare([]byte(token), []byte(w.token)) != 1 {
		w.render(rw, 403, page{Message: "安装凭据不正确。请从服务的安装目录读取。"})
		return
	}
	// 串行处理安装申请，然后读取或应用本存储卷上的基础设施配置
	if !w.mu.TryLock() {
		w.render(rw, 409, page{Message: "另一个安装请求正在处理中，请稍后重试。"})
		return
	}

	defer w.mu.Unlock()
	if w.closed {
		w.render(rw, 409, page{Message: "安装已完成。"})
		return
	}

	cfg, err := w.startup.read()
	if err != nil {
		w.render(rw, 503, page{Message: publicMessage(err)})
		return
	}
	if w.startup.complete {
		w.render(rw, 409, page{Message: "安装已完成，正在启动服务。"})
		return
	}

	p := page{Stage: "configure", Token: token, Config: cfg}
	if r.PostForm.Get("action") != "install" {
		var seed [20]byte
		rand.Read(seed[:])
		p.Seed = base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(seed[:])
		w.render(rw, 200, p)
		return
	}
	w.install(rw, r, p)
}

// install 验证操作员持有身份验证器，验证失败后仍可在向导中重试
func (w *wizard) install(rw http.ResponseWriter, r *http.Request, p page) {
	cfg, err := w.startup.formConfig(p.Config, r.PostForm)
	p.Email, p.Seed = r.PostForm.Get("admin_email"), r.PostForm.Get("admin_totp")
	if err != nil {
		p.Message = publicMessage(err)
		w.render(rw, installationStatus(err), p)
		return
	}
	p.Config = cfg

	// 记录注册时使用的时间步，防止登录时重复使用同一个验证码
	step, valid := auth.TOTPStep(p.Seed, r.PostForm.Get("code"), time.Now())
	if !valid {
		p.Message = "验证码与验证器密钥不匹配，请检查后重试。"
		w.render(rw, 400, p)
		return
	}
	o := owner{email: p.Email, password: r.PostForm.Get("admin_password"), secret: p.Seed, step: step}
	effective, err := w.startup.attempt(r.Context(), cfg, &o, false)
	if err != nil {
		p.Message = publicMessage(err)
		w.render(rw, installationStatus(err), p)
		return
	}
	w.closed = true
	w.render(rw, 200, page{Stage: "complete", LoginURL: data.StrConcat(effective.URLs.Account, "/login")})
	w.ready <- effective
}

// formConfig 核对部署覆盖项与操作员提交的基础设施配置是否一致
func (s *startup) formConfig(base *config.Config, form url.Values) (*config.Config, error) {
	if s.local.ID != "" {
		return base, nil
	}
	values := deploymentValues(base)
	supplied := map[string]string{}
	for _, key := range []string{"urls.api", "urls.account", "security.rp_id", "database.host", "database.port", "database.name",
		"database.user", "database.ssl_mode", "database.password", "redis.address", "redis.db", "redis.password"} {
		value := form.Get(key)
		if value == "" && (key == "database.password" || key == "redis.password") {
			continue
		}
		if key == "database.port" || key == "redis.db" {
			number, err := strconv.Atoi(value)
			if err != nil {
				return nil, apperrors.WithResourceID(apperrors.ErrConfigurationConnections, key)
			}
			value = strconv.Itoa(number)
		}
		values[key], supplied[key] = value, value
	}

	cfg, err := resolveFacilities(s.source, values)
	if err != nil {
		return nil, err
	}
	active := deploymentValues(cfg)
	for key, want := range supplied {
		// 将表单输入与实际生效的设施配置逐项对照，其他来源覆盖了表单值时向操作员指出该项
		if fmt.Sprint(active[key]) != want {
			return nil, apperrors.WithResourceID(apperrors.ErrInstallationOverride, key)
		}
	}
	return cfg, nil
}

// installationStatus 将安装过程的内部错误映射为面向操作员的 HTTP 响应
func installationStatus(err error) int {
	switch {
	case errors.Is(err, apperrors.ErrInstallationConflict), errors.Is(err, apperrors.ErrInstallationOverride):
		return http.StatusConflict
	case errors.Is(err, apperrors.ErrDatabaseInitialisation), errors.Is(err, apperrors.ErrCacheInitialisation), errors.Is(err, apperrors.ErrInstallationState):
		return http.StatusServiceUnavailable
	default:
		return http.StatusUnprocessableEntity
	}
}

// publicMessage 选择要展示的错误原因和字段名，同时隐藏字段值
func publicMessage(err error) string {
	d := apperrors.Describe(err)
	if field, ok := errors.AsType[*apperrors.FieldValidationError](err); ok {
		return data.StrConcat(d.Message, " (", field.Field, ")")
	}
	if len(d.ResourceIDs) > 0 {
		return data.StrConcat(d.Message, " (", strings.Join(d.ResourceIDs, ", "), ")")
	}
	if errors.Is(err, apperrors.ErrInstallationConflict) {
		return "实例已绑定数据库或已有账号，请检查部署配置。"
	}
	return d.Message
}

// render 提供禁止缓存的安装页面，页面仅使用随应用提供的脚本和资源
func (w *wizard) render(rw http.ResponseWriter, status int, p page) {
	h := rw.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	rw.WriteHeader(status)
	_ = w.view.Execute(rw, p)
}
