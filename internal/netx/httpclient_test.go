package netx

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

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

// newOrigin 启动返回固定正文的测试源站。
func newOrigin(t *testing.T, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestManagementHTTPClientRootCAs 验证管理面 transport 已注入非 nil 的根证书池。
//
// 仅注入内嵌根证书池（不读取/不回退系统证书池），且 RootCAs 始终非 nil；SetTransport
// 克隆默认 transport 并把 RootCAs 写入 TLSClientConfig。本用例不发起网络请求。
func TestManagementHTTPClientRootCAs(t *testing.T) {
	client := ManagementHTTPClient("", 3*time.Second, nil)
	tr := transportOfClient(t, client)
	if tr.TLSClientConfig == nil {
		t.Fatal("管理面 transport 应设置 TLSClientConfig")
	}
	if tr.TLSClientConfig.RootCAs == nil {
		t.Fatal("管理面 transport 的 RootCAs 不应为 nil")
	}
	if tr.TLSClientConfig.ServerName != "" {
		t.Fatalf("不应预设 ServerName，实际 %q", tr.TLSClientConfig.ServerName)
	}
}

// TestDefaultTransportWithRootCAs 验证导出 helper 克隆默认 transport 并注入 RootCAs。
func TestDefaultTransportWithRootCAs(t *testing.T) {
	tr := DefaultTransportWithRootCAs()
	if tr == nil {
		t.Fatal("DefaultTransportWithRootCAs 返回 nil")
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.RootCAs == nil {
		t.Fatal("helper 返回的 transport 应带非 nil RootCAs")
	}
	// 保留默认 transport 的环境代理语义。
	if tr.Proxy == nil {
		t.Fatal("helper 应保留默认 transport 的 Proxy（环境代理）设置")
	}
}

// TestManagementHTTPClientDirect 验证空代理返回直连且显式清零环境代理。
func TestManagementHTTPClientDirect(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("http_proxy", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("https_proxy", "http://127.0.0.1:1")
	origin := newOrigin(t, "origin")

	timeout := 3 * time.Second
	client := ManagementHTTPClient("", timeout, nil)
	tr := transportOfClient(t, client)
	if tr.Proxy != nil {
		t.Fatal("空代理时 Transport.Proxy 必须为 nil")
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
}

// TestManagementHTTPClientProxySchemes 覆盖 http/https/socks5 三种代理注入结果。
func TestManagementHTTPClientProxySchemes(t *testing.T) {
	cases := []struct {
		// name 是用例名。
		name string
		// raw 是代理串。
		raw string
		// wantProxy 表示是否应注入 Transport.Proxy。
		wantProxy bool
		// wantScheme 是非空时期望的代理 scheme。
		wantScheme string
		// wantDial 表示是否应替换 DialContext。
		wantDial bool
	}{
		{name: "http 代理", raw: "http://127.0.0.1:8080", wantProxy: true, wantScheme: "http"},
		{name: "https 代理", raw: "https://127.0.0.1:8443", wantProxy: true, wantScheme: "https"},
		{name: "socks5 代理", raw: "socks5://127.0.0.1:1080", wantDial: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := ManagementHTTPClient(tc.raw, 3*time.Second, nil)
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

// TestManagementHTTPClientHTTPProxy 验证 http 代理被真实使用。
func TestManagementHTTPClientHTTPProxy(t *testing.T) {
	var gotPath string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.String()
		_, _ = io.WriteString(w, "proxied")
	}))
	defer proxy.Close()

	client := ManagementHTTPClient(proxy.URL, 3*time.Second, nil)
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

// TestManagementHTTPClientInvalidFallback 验证非法代理回退直连且日志脱敏。
func TestManagementHTTPClientInvalidFallback(t *testing.T) {
	const secret = "hunter2-secret"
	// 缺少端口，ParseProxyURL 返回固定脱敏错误；secret 只能出现在原始值中。
	raw := "socks5://user:" + secret

	var logs []string
	logf := func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	}
	origin := newOrigin(t, "origin")

	client := ManagementHTTPClient(raw, 3*time.Second, logf)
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

// TestManagementHTTPClientIndependent 验证每次调用按传入字符串独立构造，互不影响。
func TestManagementHTTPClientIndependent(t *testing.T) {
	newProxy := func(marker string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, marker)
		}))
	}
	proxyA := newProxy("A")
	defer proxyA.Close()
	proxyB := newProxy("B")
	defer proxyB.Close()
	get := func(client *http.Client) string {
		resp, err := client.Get("http://example.invalid/path")
		if err != nil {
			t.Fatalf("经代理请求失败: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		return string(body)
	}
	if got := get(ManagementHTTPClient(proxyA.URL, 3*time.Second, nil)); got != "A" {
		t.Fatalf("代理 A 响应 = %q，期望 A", got)
	}
	if got := get(ManagementHTTPClient(proxyB.URL, 3*time.Second, nil)); got != "B" {
		t.Fatalf("代理 B 响应 = %q，期望 B", got)
	}
}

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

	origin := newOrigin(t, "origin")
	client := ManagementHTTPClient("", 3*time.Second, nil)
	tr := transportOfClient(t, client)
	if tr.Proxy != nil {
		t.Fatal("空代理时不应读取环境代理")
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
