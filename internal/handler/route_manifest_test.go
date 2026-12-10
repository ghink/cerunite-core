package handler

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// routeManifestPath 定位已注册的路由列表
const routeManifestPath = "testdata/routes.json"

// updateRouteManifest 根据当前注册的路由重新写入路由清单
var updateRouteManifest = flag.Bool("update-route-manifest", false, "rewrite the recorded list of registered routes")

// manifestRoute 描述了已注册的一条路由、请求在处理器之前经过的中间件，以及该处理器
type manifestRoute struct {
	// Method 指定 HTTP 方法
	Method string `json:"method"`
	// Path 持有已注册的路径模式
	Path string `json:"path"`
	// Guards 按请求传递的顺序列出中间件
	Guards []string `json:"guards"`
	// Handler 命名响应请求的函数
	Handler string `json:"handler"`
}

// closureSuffix 检查运行时在其包含的函数内部给出的函数字面量是否包含指定的后缀
var closureSuffix = regexp.MustCompile(`(\.func\d+)+(\.\d+)*$`)

// handlerName 通过包和函数为处理程序命名，通过创建函数的函数字面量为函数命名
func handlerName(handler fiber.Handler) string {
	name := closureSuffix.ReplaceAllString(runtime.FuncForPC(reflect.ValueOf(handler).Pointer()).Name(), "")
	name = strings.TrimPrefix(name, "git.ghink.net/ghink/cerunite-core/internal/")

	// 依赖项通过其最后两个路径元素来命名，这些路径元素标识了该包
	if parts := strings.Split(name, "/"); len(parts) > 2 && strings.Contains(parts[0], ".") {
		name = strings.Join(parts[len(parts)-2:], "/")
	}

	return name
}

// routeKey 通过方法、路径和处理程序来识别已注册的路由
func routeKey(route fiber.Route) string {
	parts := []string{route.Method, route.Path}
	for _, handler := range route.Handlers {
		parts = append(parts, runtime.FuncForPC(reflect.ValueOf(handler).Pointer()).Name())
	}
	return strings.Join(parts, " ")
}

// handlerNames 按顺序指定给定的处理程序
func handlerNames(handlers []fiber.Handler) []string {
	names := []string{}

	for _, handler := range handlers {
		names = append(names, handlerName(handler))
	}

	return names
}

// covers 报告位于前缀上的中间件是否适用于某个路径
func covers(prefix, path string) bool {
	return prefix == "/" || path == prefix || strings.HasPrefix(path, data.StrConcat(prefix, "/"))
}

// registeredRoutes 列出应用程序的所有端点，其中中间件位于端点之前，并且带有处理程序
func registeredRoutes() []manifestRoute {
	app := fiber.New()
	mount(app, "https://account.example.test")
	endpoints := map[string]bool{}

	for _, route := range app.GetRoutes(true) {
		endpoints[routeKey(route)] = true
	}

	listed := []manifestRoute{}
	mounted := map[string][]fiber.Route{}

	// 每种方法都按照注册顺序保留其路由，因此后来挂载的中间件永远不会保护更早的端点
	for _, route := range app.GetRoutes(false) {
		if !endpoints[routeKey(route)] {
			mounted[route.Method] = append(mounted[route.Method], route)
			continue
		}

		if route.Method == fiber.MethodHead {
			continue
		}

		listed = append(listed, describeRoute(route, mounted[route.Method]))
	}

	listed = mergeEveryMethod(listed)

	slices.SortFunc(listed, func(a, b manifestRoute) int {
		return strings.Compare(data.StrConcat(a.Path, " ", a.Method), data.StrConcat(b.Path, " ", b.Method))
	})

	return listed
}

// describeRoute 记录一个端点及其路径，并关联已注册的处理器
func describeRoute(route fiber.Route, mounted []fiber.Route) manifestRoute {
	guards := []string{}

	for _, middleware := range mounted {
		if covers(middleware.Path, route.Path) {
			guards = append(guards, handlerNames(middleware.Handlers)...)
		}
	}

	last := len(route.Handlers) - 1
	guards = append(guards, handlerNames(route.Handlers[:last])...)
	return manifestRoute{Method: route.Method, Path: route.Path, Guards: guards, Handler: handlerName(route.Handlers[last])}
}

// everyMethod 为每个 HTTP 方法注册路由的名称
const everyMethod = "*"

// mergeEveryMethod 用一个新的条目替换已注册的每个方法的路径的路由
func mergeEveryMethod(routes []manifestRoute) []manifestRoute {
	methods := map[string]int{}

	for _, route := range routes {
		methods[route.Path]++
	}

	// 自动的 HEAD 路由并未列出，因此每个方法所注册的路径仅缺少这一项
	complete := len(fiber.DefaultMethods) - 1
	merged := []manifestRoute{}
	seen := map[string]bool{}

	for _, route := range routes {
		if methods[route.Path] < complete {
			merged = append(merged, route)
			continue
		}

		if !seen[route.Path] {
			seen[route.Path] = true
			route.Method = everyMethod
			merged = append(merged, route)
		}
	}

	return merged
}

// TestRegisteredRoutesMatchManifest 验证记录的路由列表是否列出了所有已注册的路由及其保护机制
func TestRegisteredRoutesMatchManifest(t *testing.T) {
	current, err := json.MarshalIndent(registeredRoutes(), "", "  ")

	if err != nil {
		t.Fatal(err)
	}

	current = append(current, '\n')

	if *updateRouteManifest {
		if err := os.WriteFile(routeManifestPath, current, 0o644); err != nil {
			t.Fatal(err)
		}

		return
	}

	recorded, err := os.ReadFile(routeManifestPath)

	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(recorded, current) {
		t.Fatal("registered routes differ from testdata/routes.json; review the change and run the test with -update-route-manifest")
	}
}

// TestRouteManifestRecordsGuardsAndHandlers 验证共享中间件、组中间件和路由中间件是否按顺序到达记录的守卫
func TestRouteManifestRecordsGuardsAndHandlers(t *testing.T) {
	recorded := map[string]manifestRoute{}

	for _, route := range registeredRoutes() {
		recorded[data.StrConcat(route.Method, " ", route.Path)] = route
	}

	// 将每个请求在传递给之前，将组或路由的守卫附加到守卫上
	chain := func(base []string, guards ...string) []string { return append(slices.Clone(base), guards...) }
	boundary := []string{"middleware/requestid.New", "handler.requestLog", "handler.recoverRequest"}
	secured := chain(boundary, "handler.securityHeaders")
	validation := []string{"handler.requireCryptography", "handler.negotiateLocale", "handler/middleware.AuditContext", "handler.limitRequestBody"}
	shared := chain(secured, validation...)
	browser := chain(chain(chain(secured, "middleware/cors.New"), validation...), "handler.accountAPI")
	account := chain(browser, "handler/middleware.RequireAccount")
	console := chain(browser, "transport/browser.AdminAudience")

	expected := map[string]manifestRoute{
		"GET /healthz":                        {Guards: chain(boundary, "handler.securityHeaders"), Handler: "handler.healthCheck"},
		"GET /api/v1/public/config":           {Guards: browser, Handler: "handler.publicConfiguration"},
		"GET /api/v1/account/personal-tokens": {Guards: account, Handler: "handler/browserauth.AccountPersonalTokens"},
		"POST /api/v1/account/personal-tokens": {
			Guards:  chain(account, "handler/middleware.RequireRecent"),
			Handler: "handler/browserauth.CreateAccountPersonalToken",
		},
		"POST /api/v1/account/password": {
			Guards:  chain(account, "handler/middleware.RequireOriginal", "handler/middleware.RequireRecent"),
			Handler: "handler/browserauth.AccountPassword",
		},
		"POST /api/v1/admin-auth/elevate": {Guards: chain(console, "handler/middleware.RequireElevation"), Handler: "handler/browserauth.ElevateRecent"},
		"GET /api/v1/admin/audit/export": {
			Guards:  chain(console, "handler/middleware.RequireAdmin", "handler/middleware.RequireRecent"),
			Handler: "handler/adminapi.AuditExport",
		},
		"GET /personal/v1/me": {Guards: chain(shared, "handler/personalapi.Boundary"), Handler: "handler/personalapi.Me"},
		"* /oauth/token":      {Guards: chain(shared, "handler.limitIssuerAddress"), Handler: "handler.registerProtocolRoutes"},
	}

	for route, want := range expected {
		got, found := recorded[route]

		if !found || !slices.Equal(got.Guards, want.Guards) || got.Handler != want.Handler {
			t.Fatalf("route %s records guards %v and handler %s, expected %v and %s", route, got.Guards, got.Handler, want.Guards, want.Handler)
		}
	}
}
