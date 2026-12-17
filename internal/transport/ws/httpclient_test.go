package ws

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/proxycfg"
)

// fakeResolver 是 proxyResolver 的轻量假实现，用于覆盖非法或自定代理值。
type fakeResolver struct {
	// v 是 Get 返回的原始代理串。
	v string
}

// Get 返回构造时保存的代理串。
func (f fakeResolver) Get() string { return f.v }

// transportOfClient 断言 client 的 Transport 为 *http.Transport 并返回之。
func transportOfClient(t *testing.T, client *http.Client) *http.Transport {
	t.Helper()
	if client == nil {
		t.Fatal("client 不能为 nil")
	}
	tr, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("Transport 类型 = %T，期望 *http.Transport", client.Transport)
	}
	return tr
}

// TestManagementHTTPClientDirect 验证 nil/空 Manager 返回直连且显式清零环境代理。
func TestManagementHTTPClientDirect(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "origin")
	}))
	defer origin.Close()

	for _, tc := range []struct {
		// name 是用例名。
		name string
		// mgr 是注入的管理器。
		mgr *proxycfg.Manager
	}{
		{name: "nil Manager", mgr: nil},
		{name: "空 Manager", mgr: &proxycfg.Manager{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			timeout := 3 * time.Second
			client := managementHTTPClient(tc.mgr, timeout, nil)
			tr := transportOfClient(t, client)
			if tr.Proxy != nil {
				t.Fatal("空 Manager 时 Transport.Proxy 必须为 nil")
			}
			if client.Timeout != timeout {
				t.Fatalf("Timeout = %v，期望 %v", client.Timeout, timeout)
			}
			resp, err := client.Get(origin.URL)
			if err != nil {
				t.Fatalf("直连请求失败: %v", err)
			}
			defer func() { _ = resp.Body.Close() }()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("读取响应失败: %v", err)
			}
			if string(body) != "origin" {
				t.Fatalf("响应体 = %q，期望 origin", body)
			}
		})
	}
}

// TestManagementHTTPClientFakeResolver 用假 seam 覆盖空串与三种合法代理方案。
func TestManagementHTTPClientFakeResolver(t *testing.T) {
	cases := []struct {
		// name 是用例名。
		name string
		// raw 是假 resolver 返回的代理串。
		raw string
		// wantProxy 表示是否应注入 Transport.Proxy。
		wantProxy bool
		// wantScheme 是非空时期望的代理 scheme。
		wantScheme string
		// wantDial 表示是否应替换 DialContext。
		wantDial bool
	}{
		{name: "空串直连", raw: "", wantProxy: false},
		{name: "http 代理", raw: "http://127.0.0.1:8080", wantProxy: true, wantScheme: "http"},
		{name: "https 代理", raw: "https://127.0.0.1:8443", wantProxy: true, wantScheme: "https"},
		{name: "socks5 代理", raw: "socks5://127.0.0.1:1080", wantProxy: false, wantDial: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := managementHTTPClient(fakeResolver{v: tc.raw}, 3*time.Second, nil)
			tr := transportOfClient(t, client)
			if got := tr.Proxy != nil; got != tc.wantProxy {
				t.Fatalf("Proxy 注入 = %t，期望 %t", got, tc.wantProxy)
			}
			if tc.wantProxy {
				req, err := http.NewRequest(http.MethodGet, "http://example.invalid/x", nil)
				if err != nil {
					t.Fatalf("构造请求失败: %v", err)
				}
				proxyURL, err := tr.Proxy(req)
				if err != nil {
					t.Fatalf("Proxy 函数返回错误: %v", err)
				}
				if proxyURL == nil || proxyURL.Scheme != tc.wantScheme {
					t.Fatalf("Proxy = %+v，期望 scheme %s", proxyURL, tc.wantScheme)
				}
			}
			if tc.wantDial && tr.DialContext == nil {
				t.Fatal("socks5 应设置 Transport.DialContext")
			}
		})
	}
}

// TestManagementHTTPClientHTTPProxy 验证 http/https 代理被注入 Transport.Proxy。
func TestManagementHTTPClientHTTPProxy(t *testing.T) {
	var gotPath string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.String()
		_, _ = io.WriteString(w, "proxied")
	}))
	defer proxy.Close()

	mgr := &proxycfg.Manager{}
	if err := mgr.Set(proxy.URL); err != nil {
		t.Fatalf("设置 http 代理失败: %v", err)
	}
	client := managementHTTPClient(mgr, 3*time.Second, nil)
	tr := transportOfClient(t, client)
	if tr.Proxy == nil {
		t.Fatal("http 代理应注入 Transport.Proxy")
	}
	resp, err := client.Get("http://example.invalid/path")
	if err != nil {
		t.Fatalf("经代理请求失败: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("读取响应失败: %v", err)
	}
	if string(body) != "proxied" {
		t.Fatalf("响应体 = %q，期望 proxied", body)
	}
	if !strings.Contains(gotPath, "example.invalid") {
		t.Fatalf("代理收到的目标 = %q，期望包含 example.invalid", gotPath)
	}
}

// TestManagementHTTPClientHTTPSProxy 验证 https 代理方案被保留在 Proxy 函数中。
func TestManagementHTTPClientHTTPSProxy(t *testing.T) {
	mgr := &proxycfg.Manager{}
	if err := mgr.Set("https://127.0.0.1:9443"); err != nil {
		t.Fatalf("设置 https 代理失败: %v", err)
	}
	client := managementHTTPClient(mgr, 3*time.Second, nil)
	tr := transportOfClient(t, client)
	if tr.Proxy == nil {
		t.Fatal("https 代理应注入 Transport.Proxy")
	}
	req, err := http.NewRequest(http.MethodGet, "http://example.invalid/x", nil)
	if err != nil {
		t.Fatalf("构造请求失败: %v", err)
	}
	proxyURL, err := tr.Proxy(req)
	if err != nil {
		t.Fatalf("Proxy 函数返回错误: %v", err)
	}
	if proxyURL == nil || proxyURL.Scheme != "https" {
		t.Fatalf("Proxy = %+v，期望 https 方案", proxyURL)
	}
}

// TestManagementHTTPClientSOCKS5 验证 socks5 走 DialContext 且 Transport.Proxy 为 nil。
func TestManagementHTTPClientSOCKS5(t *testing.T) {
	mgr := &proxycfg.Manager{}
	if err := mgr.Set("socks5://127.0.0.1:1080"); err != nil {
		t.Fatalf("设置 socks5 代理失败: %v", err)
	}
	client := managementHTTPClient(mgr, 3*time.Second, nil)
	tr := transportOfClient(t, client)
	if tr.Proxy != nil {
		t.Fatal("socks5 代理不应设置 Transport.Proxy")
	}
	if tr.DialContext == nil {
		t.Fatal("socks5 代理应设置 Transport.DialContext")
	}
}

// TestManagementHTTPClientInvalidFallback 验证非法运行期值回退直连且日志脱敏。
func TestManagementHTTPClientInvalidFallback(t *testing.T) {
	const secret = "hunter2-secret"
	// 缺少端口，ParseProxyURL 返回固定脱敏错误；secret 只能出现在原始值中。
	mgr := fakeResolver{v: "socks5://user:" + secret}

	var logs []string
	logf := func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "origin")
	}))
	defer origin.Close()

	client := managementHTTPClient(mgr, 3*time.Second, logf)
	tr := transportOfClient(t, client)
	if tr.Proxy != nil {
		t.Fatal("非法代理应回退直连（Proxy 不应被注入）")
	}
	if len(logs) == 0 {
		t.Fatal("非法代理应写日志")
	}
	for _, line := range logs {
		if strings.Contains(line, secret) {
			t.Fatalf("日志泄露代理口令: %q", line)
		}
		if !strings.Contains(line, "回退直连") {
			t.Fatalf("日志缺少固定说明: %q", line)
		}
	}
	resp, err := client.Get(origin.URL)
	if err != nil {
		t.Fatalf("回退直连请求失败: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "origin" {
		t.Fatalf("回退直连响应体 = %q，期望 origin", body)
	}
}

// TestManagementHTTPClientIgnoresEnvProxy 验证 Manager 为空时不读取环境代理。
func TestManagementHTTPClientIgnoresEnvProxy(t *testing.T) {
	var proxyHits int
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxyHits++
		_, _ = io.WriteString(w, "proxied")
	}))
	defer proxy.Close()
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("http_proxy", proxy.URL)
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("https_proxy", proxy.URL)

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "origin")
	}))
	defer origin.Close()

	client := managementHTTPClient(&proxycfg.Manager{}, 3*time.Second, nil)
	tr := transportOfClient(t, client)
	if tr.Proxy != nil {
		t.Fatal("空 Manager 时不应读取环境代理")
	}
	resp, err := client.Get(origin.URL)
	if err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "origin" {
		t.Fatalf("响应体 = %q，期望 origin", body)
	}
	if proxyHits != 0 {
		t.Fatalf("不应命中环境代理，实际命中 %d 次", proxyHits)
	}
}

// TestManagementHTTPClientSwitchesOnSet 验证 Set 前后重新构造的客户端切换代理目标。
func TestManagementHTTPClientSwitchesOnSet(t *testing.T) {
	newProxy := func(marker string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, marker)
		}))
	}
	proxyA := newProxy("A")
	defer proxyA.Close()
	proxyB := newProxy("B")
	defer proxyB.Close()

	mgr := &proxycfg.Manager{}
	if err := mgr.Set(proxyA.URL); err != nil {
		t.Fatalf("设置代理 A 失败: %v", err)
	}
	if got := getThroughProxy(t, managementHTTPClient(mgr, 3*time.Second, nil)); got != "A" {
		t.Fatalf("代理 A 响应 = %q，期望 A", got)
	}
	if err := mgr.Set(proxyB.URL); err != nil {
		t.Fatalf("设置代理 B 失败: %v", err)
	}
	if got := getThroughProxy(t, managementHTTPClient(mgr, 3*time.Second, nil)); got != "B" {
		t.Fatalf("代理 B 响应 = %q，期望 B", got)
	}
}

// getThroughProxy 经 client 请求固定域名并返回响应体。
func getThroughProxy(t *testing.T, client *http.Client) string {
	t.Helper()
	resp, err := client.Get("http://example.invalid/path")
	if err != nil {
		t.Fatalf("经代理请求失败: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("读取响应失败: %v", err)
	}
	return string(body)
}
