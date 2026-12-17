package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/PoemMisty/CFData-WEB/internal/auth"
	"github.com/PoemMisty/CFData-WEB/internal/banner"
	"github.com/PoemMisty/CFData-WEB/internal/cli"
	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/debuglog"
	"github.com/PoemMisty/CFData-WEB/internal/runtimepath"
	"github.com/PoemMisty/CFData-WEB/internal/transport/ws"
)

// newTestDeps 构造仅包含 WS 服务的最小依赖，避免触碰真实配置文件。
func newTestDeps(t *testing.T) *dependencies {
	t.Helper()
	server := ws.NewServer(ws.Options{Registry: ws.NewRegistry()})
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
	})
	return &dependencies{ws: server}
}

func TestNewHTTPServerRoutes(t *testing.T) {
	if defaultAddr != "127.0.0.1:13335" {
		t.Fatalf("默认地址 = %q，期望 127.0.0.1:13335", defaultAddr)
	}

	srv := newHTTPServer(defaultAddr, newTestDeps(t))
	if srv.Addr != defaultAddr {
		t.Fatalf("监听地址 = %q，期望 %q", srv.Addr, defaultAddr)
	}
	if srv.Handler == nil {
		t.Fatal("Handler 不应为 nil")
	}

	// /ws 未携带升级头时由 WS 接入层返回 426，说明该路由挂在 ws.Handler。
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ws", nil))
	if rec.Code != http.StatusUpgradeRequired {
		t.Fatalf("/ws 状态码 = %d，期望 426（WS 处理器）", rec.Code)
	}

	// 未知无扩展名路径由 webui 的 SPA 回退处理：已构建返回 200，未构建返回
	// 可读 404；两种都不是 Go 默认的空 404，说明 "/" 已挂载 webui。
	rec = httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/dashboard", nil))
	if rec.Code != http.StatusOK && rec.Code != http.StatusNotFound {
		t.Fatalf("/dashboard 状态码 = %d，期望 200 或 404", rec.Code)
	}
	if rec.Code == http.StatusNotFound && !strings.Contains(rec.Body.String(), "前端资源尚未构建") {
		t.Fatalf("/dashboard 404 未命中 webui 提示: %q", rec.Body.String())
	}
}

// TestConfigInitOnConnect 验证真实握手后下发 config/init，并覆盖 proxy 处理器注册：
// proxy/get 回显 id，非法 proxy/set 回 success=false 且不泄露 userinfo。
func TestConfigInitOnConnect(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "cfdata-config.json")
	deps, err := buildDependencies(cliOptions{configPath: configPath})
	if err != nil {
		t.Fatalf("buildDependencies 失败: %v", err)
	}
	if deps.configStore == nil || deps.proxy == nil || deps.tasks == nil {
		t.Fatal("configStore/proxy/tasks 不应为 nil")
	}
	// 写入与默认值可区分的配置，确保断言能发现 OnConnect 接错 Store 的问题。
	want := config.Default()
	want.Mode = config.ModeNSB
	want.Official.Port = 8443
	want.Output.GitHub.Token = "init-token"
	// 跳过地区/代理检测：既避免测试触发真实外网请求，又让异步主动下发立即返回
	// SKIPPED，无需等待最多 7s 的检测超时。
	want.Runtime.SkipGeo = true
	if reflect.DeepEqual(want, config.Default()) {
		t.Fatal("测试配置必须与默认值不同")
	}
	if err := deps.configStore.Save(want); err != nil {
		t.Fatalf("写入可区分配置失败: %v", err)
	}
	// 拨号前写入需归一化的运行期值，使 proxy/get 的断言能区分“读取 Manager”
	// 与“错误实现返回空值/同源同值”。
	const wantProxy = "socks5://u:p@127.0.0.1:1080"
	if err := deps.proxy.Set("socks5h://u:p@127.0.0.1:1080"); err != nil {
		t.Fatalf("设置测试运行期代理失败: %v", err)
	}
	t.Cleanup(func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := deps.ws.Shutdown(shutdownCtx); err != nil {
			t.Errorf("关闭 WS 服务失败: %v", err)
		}
	})

	ts := httptest.NewServer(newHTTPServer(defaultAddr, deps).Handler)
	t.Cleanup(ts.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	url := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"
	conn, _, err := websocket.Dial(ctx, url, nil)
	if err != nil {
		t.Fatalf("拨号失败: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close(websocket.StatusNormalClosure, "") })

	_, data, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("读取 config/init 失败: %v", err)
	}
	assertConfigInit(t, data, want)
	assertProxyGet(t, ctx, conn, wantProxy)
	assertProxySetFailure(t, ctx, conn, deps, "topsecret")
}

// assertConfigInit 解析并校验 config/init 信封内容。
func assertConfigInit(t *testing.T, data []byte, want config.File) {
	t.Helper()
	env, err := ws.ParseEnvelope(data)
	if err != nil {
		t.Fatalf("解析 config/init 信封失败: %v (%s)", err, data)
	}
	if env.Type != "config/init" || env.ID != "" {
		t.Fatalf("config/init 信封异常: %+v", env)
	}
	var payload struct {
		Config config.File `json:"config"`
	}
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析 config/init 负载失败: %v", err)
	}
	if !reflect.DeepEqual(payload.Config, want) {
		t.Fatalf("config/init 内容与写入配置不一致:\n got=%+v\nwant=%+v", payload.Config, want)
	}
}

// readSkippingBackground 读取下一个非主动广播信封原始数据。
//
// OnConnect 会主动下发 system/proxy_country 与 speed/url_status（均空 id），其到达
// 时机不确定，可能与请求/响应交错；测试按类型过滤，只关心目标回执。
func readSkippingBackground(t *testing.T, ctx context.Context, conn *websocket.Conn) []byte {
	t.Helper()
	for {
		_, data, err := conn.Read(ctx)
		if err != nil {
			t.Fatalf("读取 WS 帧失败: %v", err)
		}
		env, err := ws.ParseEnvelope(data)
		if err != nil {
			t.Fatalf("解析 WS 信封失败: %v (%s)", err, data)
		}
		if env.Type == ws.TypeSystemProxyCountry || env.Type == ws.TypeSpeedURLStatus {
			continue
		}
		return data
	}
}

// assertProxyGet 发送 proxy/get，断言回显 id 且值为归一化后的精确运行期代理。
func assertProxyGet(t *testing.T, ctx context.Context, conn *websocket.Conn, wantProxy string) {
	t.Helper()
	frame, err := json.Marshal(map[string]any{"v": 2, "type": ws.TypeProxyGet, "id": "p-get"})
	if err != nil {
		t.Fatalf("构造 proxy/get 失败: %v", err)
	}
	if err := conn.Write(ctx, websocket.MessageText, frame); err != nil {
		t.Fatalf("发送 proxy/get 失败: %v", err)
	}
	data := readSkippingBackground(t, ctx, conn)
	env, err := ws.ParseEnvelope(data)
	if err != nil {
		t.Fatalf("解析 proxy/data 失败: %v", err)
	}
	if env.Type != ws.TypeProxyData || env.ID != "p-get" {
		t.Fatalf("proxy/data 回执异常: %+v", env)
	}
	var payload struct {
		Proxy string `json:"proxy"`
	}
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析 proxy/data 负载失败: %v", err)
	}
	if payload.Proxy != wantProxy {
		t.Fatalf("proxy/data = %q，期望归一化运行期值 %q", payload.Proxy, wantProxy)
	}
}

// assertProxySetFailure 发送含 userinfo 的非法 proxy/set，断言失败回执脱敏且状态不变。
func assertProxySetFailure(t *testing.T, ctx context.Context, conn *websocket.Conn, deps *dependencies, secret string) {
	t.Helper()
	before := deps.proxy.Get()
	frame, err := json.Marshal(map[string]any{
		"v": 2, "type": ws.TypeProxySet, "id": "p-set",
		"data": map[string]string{"proxy": "socks5://user:" + secret + "@127.0.0.1:1080/%zz"},
	})
	if err != nil {
		t.Fatalf("构造 proxy/set 失败: %v", err)
	}
	if err := conn.Write(ctx, websocket.MessageText, frame); err != nil {
		t.Fatalf("发送 proxy/set 失败: %v", err)
	}
	data := readSkippingBackground(t, ctx, conn)
	env, err := ws.ParseEnvelope(data)
	if err != nil {
		t.Fatalf("解析 proxy/saved 失败: %v", err)
	}
	if env.Type != ws.TypeProxySaved || env.ID != "p-set" {
		t.Fatalf("proxy/saved 回执异常: %+v", env)
	}
	var payload struct {
		Success bool   `json:"success"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析 proxy/saved 负载失败: %v", err)
	}
	if payload.Success {
		t.Fatal("非法代理设置应失败")
	}
	if payload.Message == "" {
		t.Fatal("非法代理设置应给出面向用户错误")
	}
	if strings.Contains(payload.Message, "127.0.0.1:1080/%zz") {
		t.Fatalf("失败回执泄露原始 URL 片段: %q", payload.Message)
	}
	if strings.Contains(payload.Message, secret) {
		t.Fatalf("失败回执泄露 userinfo: %q", payload.Message)
	}
	if deps.proxy.Get() != before {
		t.Fatalf("失败设置改变了运行期值: got=%q want=%q", deps.proxy.Get(), before)
	}
}

// TestBuildDependenciesToleratesUnwritableConfig 验证配置创建失败（父路径是普通
// 文件，模拟不可写路径）时 buildDependencies 降级为内存默认配置而非返回错误。
func TestBuildDependenciesToleratesUnwritableConfig(t *testing.T) {
	dir := t.TempDir()
	notDir := filepath.Join(dir, "notadir")
	if err := os.WriteFile(notDir, []byte("x"), 0o600); err != nil {
		t.Fatalf("写入父路径文件失败: %v", err)
	}
	configPath := filepath.Join(notDir, "cfdata-config.json")

	deps, err := buildDependencies(cliOptions{configPath: configPath})
	if err != nil {
		t.Fatalf("配置创建失败时应降级继续启动，实际错误: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = deps.ws.Shutdown(ctx)
	})
	if deps.configCreated {
		t.Fatal("降级启动时 configCreated 应为 false")
	}
	if deps.configStore == nil {
		t.Fatal("降级启动仍应构造 configStore")
	}
	if got := deps.configStore.Get(); !reflect.DeepEqual(got, config.Default()) {
		t.Fatalf("应使用内存默认配置:\n got=%+v\nwant=%+v", got, config.Default())
	}
}

// TestBuildDependenciesCorruptConfigFails 验证已存在但损坏的配置仍作为致命错误
// 返回，不会被当作 ErrCreateFailed 降级吞掉（父路径正常、文件内容非法）。
func TestBuildDependenciesCorruptConfigFails(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "cfdata-config.json")
	if err := os.WriteFile(configPath, []byte("{not-json"), 0o600); err != nil {
		t.Fatalf("写入损坏配置失败: %v", err)
	}

	if _, err := buildDependencies(cliOptions{configPath: configPath}); err == nil {
		t.Fatal("损坏配置应返回错误，不能被降级吞掉")
	}
}

// TestRunConfigLoadError 验证配置路径为目录时 run 返回错误，覆盖装配期
// 加载失败分支（不启动 HTTP/WS，也不触碰信号处理）。
func TestRunConfigLoadError(t *testing.T) {
	err := run(cliOptions{configPath: t.TempDir()})
	if err == nil {
		t.Fatal("配置路径为目录时 run 应返回错误")
	}
	if !strings.Contains(err.Error(), "加载配置失败") {
		t.Fatalf("错误缺少加载失败上下文: %v", err)
	}
}

// TestIsCLIInvocation 验证顶层分派：未知子命令交 CLI，web/无参/--addr 走 Web。
func TestIsCLIInvocation(t *testing.T) {
	cases := []struct {
		// name 是用例名。
		name string
		// args 是输入参数。
		args []string
		// want 表示是否应交给 CLI。
		want bool
	}{
		{name: "无参数走 Web", args: nil, want: false},
		{name: "web 走 Web", args: []string{"web", "--addr", "x"}, want: false},
		{name: "--addr 走 Web", args: []string{"--addr", "x"}, want: false},
		{name: "official", args: []string{"official"}, want: true},
		{name: "拼错子命令", args: []string{"officia"}, want: true},
		{name: "未知子命令", args: []string{"bogus"}, want: true},
		{name: "--help", args: []string{"--help"}, want: true},
		{name: "-h", args: []string{"-h"}, want: true},
		{name: "--version", args: []string{"--version"}, want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isCLIInvocation(tc.args); got != tc.want {
				t.Fatalf("isCLIInvocation(%v) = %t，期望 %t", tc.args, got, tc.want)
			}
		})
	}
}

// TestUnknownSubcommandDoesNotStartWeb 验证未知子命令返回错误（不进入 Web 启动路径）。
func TestUnknownSubcommandDoesNotStartWeb(t *testing.T) {
	err := cli.Run([]string{"bogus"}, "test")
	if err == nil || !strings.Contains(err.Error(), "未知子命令") {
		t.Fatalf("未知子命令应返回错误，实际: %v", err)
	}
}

// TestParseFlagsRejectsExtraArgs 验证 web 启动拒绝多余位置参数且正常参数不回归。
func TestParseFlagsRejectsExtraArgs(t *testing.T) {
	opts, err := parseFlags([]string{"--addr", "127.0.0.1:0", "--config", "x.json"})
	if err != nil {
		t.Fatalf("正常参数解析失败: %v", err)
	}
	if opts.addr != "127.0.0.1:0" || opts.configPath != "x.json" {
		t.Fatalf("解析结果异常: %+v", opts)
	}
	if _, err := parseFlags([]string{"bogus"}); err == nil || !strings.Contains(err.Error(), "web 不接受多余参数") {
		t.Fatalf("多余位置参数应报错，实际: %v", err)
	}
}

func TestShutdownServersNoConnections(t *testing.T) {
	deps := newTestDeps(t)
	srv := newHTTPServer(defaultAddr, deps)

	done := make(chan error, 1)
	go func() { done <- shutdownServers(deps.ws, srv) }()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("无连接时优雅关闭应成功: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("优雅关闭未在超时保护内返回")
	}
}

// newAuthTestDeps 构造启用认证的最小依赖，复用 WS 服务但注入认证器。
func newAuthTestDeps(t *testing.T, user, password string) *dependencies {
	t.Helper()
	deps := newTestDeps(t)
	deps.auth = auth.New(auth.Config{Username: user, Password: password, SessionTTL: time.Hour})
	return deps
}

// TestAuthProtectsRoutes 验证启用认证后页面 302、/ws 401、登录后放行、错误凭据被拒。
func TestAuthProtectsRoutes(t *testing.T) {
	handler := buildHandler(newAuthTestDeps(t, "admin", "secret"))

	// 未登录页面请求应跳转登录页。
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/auth/login" {
		t.Fatalf("未登录 / 应 302 /auth/login，实际 %d %q", rec.Code, rec.Header().Get("Location"))
	}

	// 未登录 WS 请求应 401 而不是重定向。
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ws", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("未登录 /ws 应 401，实际 %d", rec.Code)
	}

	// 登录页可访问。
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/login", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /auth/login 应 200，实际 %d", rec.Code)
	}

	// 错误凭据：表单 302 ?error=1。
	rec = httptest.NewRecorder()
	badReq := httptest.NewRequest(http.MethodPost, "/auth/login",
		strings.NewReader("username=admin&password=wrong"))
	badReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	handler.ServeHTTP(rec, badReq)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/auth/login?error=1" {
		t.Fatalf("错误凭据应 302 ?error=1，实际 %d %q", rec.Code, rec.Header().Get("Location"))
	}

	// 正确凭据：设置会话 Cookie 并 302 /。
	rec = httptest.NewRecorder()
	okReq := httptest.NewRequest(http.MethodPost, "/auth/login",
		strings.NewReader("username=admin&password=secret"))
	okReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	handler.ServeHTTP(rec, okReq)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/" {
		t.Fatalf("正确凭据应 302 /，实际 %d %q", rec.Code, rec.Header().Get("Location"))
	}
	var session *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "session_id" {
			session = c
		}
	}
	if session == nil || session.Value == "" {
		t.Fatal("登录成功应设置非空 session_id Cookie")
	}

	// 携带会话 Cookie 后页面必须真正放行（200），不能仅以“非 302/401”判定。
	rec = httptest.NewRecorder()
	authedReq := httptest.NewRequest(http.MethodGet, "/", nil)
	authedReq.AddCookie(session)
	handler.ServeHTTP(rec, authedReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("登录后 / 应 200，实际 %d", rec.Code)
	}
}

// TestLogDownloadRouteAuthAndPriority 验证 /logs/debug 受认证保护且不被 SPA 兜底拦截。
//
// 临时目录写入 cfdata-debug.log 并注入启用状态；未登录 GET 应 302 登录页，登录后
// GET 返回日志原文（而非 index.html）、HEAD 返回空 body 与正确长度，证明该路由优先
// 于 "/" 的 SPA 回退。
func TestLogDownloadRouteAuthAndPriority(t *testing.T) {
	const content = "server debug log\n"
	path := filepath.Join(t.TempDir(), "cfdata-debug.log")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("写入调试日志失败: %v", err)
	}
	deps := newAuthTestDeps(t, "admin", "secret")
	deps.debugLogPath = path
	deps.debugActive = func() bool { return true }
	handler := buildHandler(deps)

	// 未登录：应跳转登录页，而不是读取日志。
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/logs/debug", nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/auth/login" {
		t.Fatalf("未登录 /logs/debug 应 302 /auth/login，实际 %d %q", rec.Code, rec.Header().Get("Location"))
	}

	// 登录获取会话 Cookie。
	rec = httptest.NewRecorder()
	loginReq := httptest.NewRequest(http.MethodPost, "/auth/login",
		strings.NewReader("username=admin&password=secret"))
	loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	handler.ServeHTTP(rec, loginReq)
	var session *http.Cookie
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == "session_id" {
			session = cookie
		}
	}
	if session == nil || session.Value == "" {
		t.Fatal("登录成功应设置非空 session_id Cookie")
	}

	// 登录后 GET：返回日志原文，证明未落到 "/" 的 SPA 首页。
	rec = httptest.NewRecorder()
	getReq := httptest.NewRequest(http.MethodGet, "/logs/debug", nil)
	getReq.AddCookie(session)
	handler.ServeHTTP(rec, getReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("登录后 GET /logs/debug 应 200，实际 %d", rec.Code)
	}
	if rec.Body.String() != content {
		t.Fatalf("body = %q，期望日志原文 %q", rec.Body.String(), content)
	}
	if strings.Contains(rec.Body.String(), "<html") {
		t.Fatal("GET /logs/debug 不应返回 SPA HTML")
	}
	if got := rec.Header().Get("Content-Disposition"); got != `attachment; filename="cfdata-debug.log"` {
		t.Fatalf("Content-Disposition = %q", got)
	}

	// HEAD：200、空 body、Content-Length 为文件长度。
	rec = httptest.NewRecorder()
	headReq := httptest.NewRequest(http.MethodHead, "/logs/debug", nil)
	headReq.AddCookie(session)
	handler.ServeHTTP(rec, headReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("登录后 HEAD /logs/debug 应 200，实际 %d", rec.Code)
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("HEAD body 长度 = %d，期望 0", rec.Body.Len())
	}
	if got := rec.Header().Get("Content-Length"); got != strconv.Itoa(len(content)) {
		t.Fatalf("Content-Length = %q，期望 %d", got, len(content))
	}
}

// TestAuthFaviconExempt 验证图标资源豁免认证。
//
// 以 /favicon.svg 的状态判断 dist 是否已构建：已构建时三个图标都应返回 200，
// 且 apple-touch-icon.png 的 Content-Type 为 image/png；未构建时可返回 404，
// 但绝不能是 302 重定向或 401（说明被认证中间件拦截）。这样既校验豁免生效，
// 又不强耦合 dist 资产是否存在的测试环境。
func TestAuthFaviconExempt(t *testing.T) {
	handler := buildHandler(newAuthTestDeps(t, "admin", "secret"))

	svg := httptest.NewRecorder()
	handler.ServeHTTP(svg, httptest.NewRequest(http.MethodGet, "/favicon.svg", nil))
	if svg.Code == http.StatusFound || svg.Code == http.StatusUnauthorized {
		t.Fatalf("favicon.svg 应豁免认证（非 302/401），实际 %d", svg.Code)
	}
	built := svg.Code == http.StatusOK

	paths := []string{"/favicon.ico", "/apple-touch-icon.png"}
	for _, path := range paths {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code == http.StatusFound || rec.Code == http.StatusUnauthorized {
			t.Fatalf("%s 应豁免认证（非 302/401），实际 %d", path, rec.Code)
		}
		if built && rec.Code != http.StatusOK {
			t.Fatalf("dist 已构建时 %s 应返回 200，实际 %d", path, rec.Code)
		}
	}

	if !built {
		return
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/apple-touch-icon.png", nil))
	if contentType := rec.Header().Get("Content-Type"); !strings.HasPrefix(contentType, "image/png") {
		t.Fatalf("apple-touch-icon.png Content-Type = %q，期望 image/png", contentType)
	}
}

// TestAuthDisabledPassesThrough 验证未配置凭据时不拦截任何请求。
func TestAuthDisabledPassesThrough(t *testing.T) {
	handler := buildHandler(newTestDeps(t))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/dashboard", nil))
	if rec.Code == http.StatusFound || rec.Code == http.StatusUnauthorized {
		t.Fatalf("未启用认证时不应拦截，实际 %d", rec.Code)
	}
	// /auth/login 在未启用时直接跳首页。
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/login", nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/" {
		t.Fatalf("未启用认证时 GET /auth/login 应 302 /，实际 %d %q", rec.Code, rec.Header().Get("Location"))
	}
}

// TestParseFlagsAuth 验证认证相关参数：默认值、显式覆盖与 <=0 会话时长。
func TestParseFlagsAuth(t *testing.T) {
	opts, err := parseFlags(nil)
	if err != nil {
		t.Fatalf("默认解析失败: %v", err)
	}
	if opts.user != "" || opts.password != "" {
		t.Fatalf("默认应不启用认证，实际 user=%q password=%q", opts.user, opts.password)
	}
	if opts.sessionMinutes != defaultSessionMinutes {
		t.Fatalf("默认会话分钟 = %d，期望 %d", opts.sessionMinutes, defaultSessionMinutes)
	}

	opts, err = parseFlags([]string{"--user", "u", "-password", "p", "--session", "30"})
	if err != nil {
		t.Fatalf("认证参数解析失败: %v", err)
	}
	if opts.user != "u" || opts.password != "p" || opts.sessionMinutes != 30 {
		t.Fatalf("认证参数解析异常: %+v", opts)
	}
}

// TestIsLoopbackHost 验证回环判定：空 host/0.0.0.0 视为非回环，IPv6 回环放行。
func TestIsLoopbackHost(t *testing.T) {
	cases := []struct {
		// addr 是监听地址。
		addr string
		// want 是期望是否为回环。
		want bool
	}{
		{addr: "127.0.0.1:8080", want: true},
		{addr: "[::1]:8080", want: true},
		{addr: "localhost:8080", want: true},
		{addr: "0.0.0.0:8080", want: false},
		{addr: ":8080", want: false},
		{addr: "example.com:8080", want: false},
	}
	for _, tc := range cases {
		if got := isLoopbackHost(tc.addr); got != tc.want {
			t.Fatalf("isLoopbackHost(%q) = %t，期望 %t", tc.addr, got, tc.want)
		}
	}
}

// TestHalfAuthConfigWarning 验证半配置告警判定：仅 user 或仅 password 时告警。
func TestHalfAuthConfigWarning(t *testing.T) {
	const wantMsg = "警告：需要同时设置 -user 和 -password 才会启用认证"
	cases := []struct {
		// name 是用例名。
		name string
		// user 是用户名参数。
		user string
		// password 是密码参数。
		password string
		// wantOK 表示是否应告警。
		wantOK bool
	}{
		{name: "都为空", user: "", password: "", wantOK: false},
		{name: "仅用户名", user: "u", password: "", wantOK: true},
		{name: "仅密码", user: "", password: "p", wantOK: true},
		{name: "同时设置", user: "u", password: "p", wantOK: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msg, ok := halfAuthConfigWarning(tc.user, tc.password)
			if ok != tc.wantOK {
				t.Fatalf("halfAuthConfigWarning(%q,%q) ok = %t，期望 %t", tc.user, tc.password, ok, tc.wantOK)
			}
			if ok && msg != wantMsg {
				t.Fatalf("告警文案 = %q，期望 %q", msg, wantMsg)
			}
			if !ok && msg != "" {
				t.Fatalf("不告警时应返回空文案，实际 %q", msg)
			}
		})
	}
}

// TestShouldWarnInsecureExposure 验证“非回环且未认证”告警判定。
func TestShouldWarnInsecureExposure(t *testing.T) {
	cases := []struct {
		// name 是用例名。
		name string
		// addr 是监听地址。
		addr string
		// authEnabled 表示认证是否启用。
		authEnabled bool
		// want 表示是否应告警。
		want bool
	}{
		{name: "回环未认证不告警", addr: "127.0.0.1:8080", authEnabled: false, want: false},
		{name: "回环已认证不告警", addr: "127.0.0.1:8080", authEnabled: true, want: false},
		{name: "非回环未认证告警", addr: "0.0.0.0:8080", authEnabled: false, want: true},
		{name: "全部网卡未认证告警", addr: ":8080", authEnabled: false, want: true},
		{name: "非回环已认证不告警", addr: "0.0.0.0:8080", authEnabled: true, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldWarnInsecureExposure(tc.addr, tc.authEnabled); got != tc.want {
				t.Fatalf("shouldWarnInsecureExposure(%q,%t) = %t，期望 %t", tc.addr, tc.authEnabled, got, tc.want)
			}
		})
	}
}

// TestDisplayWebAddr 覆盖空 host/0.0.0.0/:: 映射 localhost、IPv6 方括号与非法地址保留。
func TestDisplayWebAddr(t *testing.T) {
	cases := []struct {
		name string
		addr string
		want string
	}{
		{name: "空 host", addr: ":13335", want: "localhost:13335"},
		{name: "全零 IPv4", addr: "0.0.0.0:13335", want: "localhost:13335"},
		{name: "全零 IPv6", addr: "[::]:13335", want: "localhost:13335"},
		{name: "回环 IPv4", addr: "127.0.0.1:13335", want: "127.0.0.1:13335"},
		{name: "回环 IPv6", addr: "[::1]:13335", want: "[::1]:13335"},
		{name: "具体监听地址", addr: "192.0.2.10:8443", want: "192.0.2.10:8443"},
		{name: "IPv6 具体地址", addr: "[2001:db8::1]:8443", want: "[2001:db8::1]:8443"},
		{name: "无法解析原样返回", addr: "bad-addr", want: "bad-addr"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := displayWebAddr(tc.addr); got != tc.want {
				t.Fatalf("displayWebAddr(%q) = %q，期望 %q", tc.addr, got, tc.want)
			}
		})
	}
}

// TestAuthSummaryText 覆盖未启用、会话时长回退与空用户名脱敏占位。
func TestAuthSummaryText(t *testing.T) {
	if got := authSummaryText(false, "alice", 30); got != "未启用" {
		t.Fatalf("未启用认证摘要 = %q，期望 未启用", got)
	}
	if got := authSummaryText(true, "  alice  ", 30); got != "已启用（用户名: alice，会话有效期: 30 分钟）" {
		t.Fatalf("认证摘要 = %q", got)
	}
	if got := authSummaryText(true, "", 0); got != "已启用（用户名: (未记录)，会话有效期: 720 分钟）" {
		t.Fatalf("空用户名/<=0 会话摘要 = %q", got)
	}
}

// TestPrintStartupBanner 验证绿色加粗横幅、版本、脱敏配置摘要与访问地址。
func TestPrintStartupBanner(t *testing.T) {
	cfg := config.Default()
	cfg.Network.DNS = "1.1.1.1, 9.9.9.9"
	cfg.Network.Proxy = "socks5://proxyuser:proxypass@192.0.2.1:1080"
	cfg.Runtime.Debug = "all"
	cfg.Runtime.NoColor = false
	cfg.Runtime.SkipGeo = true
	cfg.Official.Speed.URL = "https://speed.example/official"
	cfg.NSB.Speed.URL = "https://speed.example/nsb"
	cfg.Output.GitHub.Token = "top-secret-token"
	opts := cliOptions{
		addr:           "0.0.0.0:13335",
		configPath:     "cfg/cfdata-config.json",
		user:           "alice",
		password:       "supersecret-password",
		sessionMinutes: 30,
	}
	var buf bytes.Buffer
	printStartupBanner(&buf, bannerOptions{
		version:         "v9.9.9",
		cfg:             cfg,
		cliOpts:         opts,
		authEnabled:     true,
		proxyConfigured: true,
		addr:            opts.addr,
		debugLogPath:    debuglog.DefaultPath(),
	})
	got := buf.String()

	wantParts := []string{
		"\x1b[1;32mby:GitHub/PoemMisty\x1b[0m\n\n",
		"CFData-WEB 版本: v9.9.9\n",
		"认证: 已启用（用户名: alice，会话有效期: 30 分钟）\n",
		"测速网址: 官方=https://speed.example/official | 非标=https://speed.example/nsb\n",
		"地区验证: 跳过（skip-geo）\n",
		"当前 DNS: 1.1.1.1:53, 9.9.9.9:53\n",
		"调试模式: 开启（等级: all，日志: " + debuglog.DefaultPath() + "）\n",
		"配置路径: " + runtimepath.Resolve(opts.configPath) + "（schema=" +
			string(rune('0'+cfg.Schema)) + "，mode=" + cfg.Mode + "）\n",
		"管理面代理: 已配置\n",
		"服务启动于 http://localhost:13335\n",
		"服务启动成功，复制 http://localhost:13335 到浏览器打开\n",
	}
	for _, part := range wantParts {
		if !strings.Contains(got, part) {
			t.Fatalf("启动横幅缺少 %q\n完整输出:\n%s", part, got)
		}
	}
	for _, line := range banner.Lines() {
		if !strings.Contains(got, "\x1b[1;32m"+line+"\x1b[0m\n") {
			t.Fatalf("启动横幅缺少绿色块字行 %q\n完整输出:\n%s", line, got)
		}
	}
	if strings.Contains(got, "ＣＦＤＡＴＡ-ＷＥＢ") {
		t.Fatalf("启动横幅不应再使用全角旧标题: %q", got)
	}
	if !strings.HasPrefix(got, "\n") {
		t.Fatalf("启动横幅应以空行开头: %q", got)
	}
	for _, secret := range []string{"supersecret-password", cfg.Output.GitHub.Token, "proxypass", "proxyuser"} {
		if strings.Contains(got, secret) {
			t.Fatalf("启动横幅泄露敏感信息 %q: %q", secret, got)
		}
	}
	// 输出不应包含时间戳（日期/时分秒形态）。
	if strings.Contains(got, time.Now().Format("2006-01-02")) {
		t.Fatalf("启动横幅不应含时间戳: %q", got)
	}
}

// TestPrintStartupBannerNoColorAndDefaults 验证 noColor 关闭 ANSI 且空 DNS 回退内置默认值。
func TestPrintStartupBannerNoColorAndDefaults(t *testing.T) {
	cfg := config.Default()
	cfg.Network.DNS = "   "
	cfg.Runtime.NoColor = true
	cfg.Runtime.Debug = "false"
	opts := cliOptions{addr: ":13335", configPath: "cfdata-config.json", sessionMinutes: 720}
	var buf bytes.Buffer
	printStartupBanner(&buf, bannerOptions{
		version:         "dev",
		cfg:             cfg,
		cliOpts:         opts,
		authEnabled:     false,
		proxyConfigured: false,
		addr:            opts.addr,
	})
	got := buf.String()
	if strings.Contains(got, "\x1b[") {
		t.Fatalf("noColor=true 不应输出 ANSI: %q", got)
	}
	for _, want := range []string{
		"\nby:GitHub/PoemMisty\n\n",
		"CFData-WEB 版本: dev\n",
		"认证: 未启用\n",
		"地区验证: 启用\n",
		"当前 DNS: 223.5.5.5:53, 8.8.8.8:53\n",
		"调试模式: 关闭（等级: error，日志: " + debuglog.DefaultPath() + "）\n",
		"管理面代理: 未配置\n",
		"服务启动于 http://localhost:13335\n",
		"服务启动成功，复制 http://localhost:13335 到浏览器打开\n",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("启动横幅缺少 %q\n完整输出:\n%s", want, got)
		}
	}
	for _, line := range banner.Lines() {
		if !strings.Contains(got, "\n"+line+"\n") {
			t.Fatalf("noColor 启动横幅缺少块字行 %q\n完整输出:\n%s", line, got)
		}
	}
	if strings.Contains(got, "\x1b[") {
		t.Fatalf("noColor 输出包含 ANSI: %q", got)
	}
}
