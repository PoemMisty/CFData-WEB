package netx

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// countingListener 包装 net.Listener 并统计 Accept 次数。
type countingListener struct {
	net.Listener
	count int32
}

// Accept 委托底层监听并统计成功接受的连接数。
func (l *countingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		atomic.AddInt32(&l.count, 1)
	}
	return conn, err
}

// accepted 返回已接受的连接数。
func (l *countingListener) accepted() int32 { return atomic.LoadInt32(&l.count) }

// TestParseHTTPProbeTargetDefaults 覆盖 URL 为空时按端口推导 scheme 的默认路径。
func TestParseHTTPProbeTargetDefaults(t *testing.T) {
	tests := []struct {
		name       string
		port       int
		wantScheme string
		wantTLS    bool
	}{
		{name: "443", port: 443, wantScheme: "https", wantTLS: true},
		{name: "80", port: 80, wantScheme: "http", wantTLS: false},
		{name: "8443", port: 8443, wantScheme: "https", wantTLS: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			target, err := parseHTTPProbeTarget(HTTPingOptions{IP: "1.1.1.1", Port: tt.port})
			if err != nil {
				t.Fatalf("parseHTTPProbeTarget 失败: %v", err)
			}
			wantURL := tt.wantScheme + "://" + TraceURL
			if target.reqURL != wantURL {
				t.Fatalf("reqURL = %q, want %q", target.reqURL, wantURL)
			}
			if target.isTLS != tt.wantTLS {
				t.Fatalf("isTLS = %v, want %v", target.isTLS, tt.wantTLS)
			}
			if target.host != TraceHost {
				t.Fatalf("Host = %q, want %q", target.host, TraceHost)
			}
			if target.serverName != TraceHost {
				t.Fatalf("ServerName = %q, want %q", target.serverName, TraceHost)
			}
		})
	}
}

// TestParseHTTPProbeTargetSchemeOverridesPort 验证 URL 覆盖时是否 TLS 完全由
// URL 的 scheme 决定，与选项中的 Port 无关（Port 仅用于实际 dial）。
func TestParseHTTPProbeTargetSchemeOverridesPort(t *testing.T) {
	tests := []struct {
		name    string
		port    int
		rawURL  string
		wantTLS bool
	}{
		{name: "http 配 443 端口不启用 TLS", port: 443, rawURL: "http://example.com:443/cdn-cgi/trace", wantTLS: false},
		{name: "https 配 80 端口启用 TLS", port: 80, rawURL: "https://example.com:80/cdn-cgi/trace", wantTLS: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			target, err := parseHTTPProbeTarget(HTTPingOptions{IP: "1.1.1.1", Port: tt.port, URL: tt.rawURL})
			if err != nil {
				t.Fatalf("parseHTTPProbeTarget 失败: %v", err)
			}
			if target.isTLS != tt.wantTLS {
				t.Fatalf("isTLS = %v, want %v（scheme 应覆盖端口判定）", target.isTLS, tt.wantTLS)
			}
			if target.reqURL != tt.rawURL {
				t.Fatalf("reqURL = %q, want %q", target.reqURL, tt.rawURL)
			}
		})
	}
}

// TestNewProbeTransportTLSConfig 验证 TLS 时注入的 ServerName 与非 TLS 时无配置。
func TestNewProbeTransportTLSConfig(t *testing.T) {
	tlsTarget, err := parseHTTPProbeTarget(HTTPingOptions{Port: 443})
	if err != nil {
		t.Fatalf("parseHTTPProbeTarget 失败: %v", err)
	}
	tr := newProbeTransport(nil, tlsTarget, HTTPingOptions{})
	if tr.TLSClientConfig == nil {
		t.Fatal("TLS 目标应设置 TLSClientConfig")
	}
	if tr.TLSClientConfig.ServerName != TraceHost {
		t.Fatalf("ServerName = %q, want %q", tr.TLSClientConfig.ServerName, TraceHost)
	}

	plainTarget, err := parseHTTPProbeTarget(HTTPingOptions{Port: 80})
	if err != nil {
		t.Fatalf("parseHTTPProbeTarget 失败: %v", err)
	}
	if tr := newProbeTransport(nil, plainTarget, HTTPingOptions{}); tr.TLSClientConfig != nil {
		t.Fatal("非 TLS 目标不应设置 TLSClientConfig")
	}

	// URL 覆盖时 Host 头保留端口，SNI 仅取主机名。
	urlTarget, err := parseHTTPProbeTarget(HTTPingOptions{
		Port: 443, URL: "https://example.com:8443/cdn-cgi/trace",
	})
	if err != nil {
		t.Fatalf("parseHTTPProbeTarget 失败: %v", err)
	}
	if urlTarget.host != "example.com:8443" {
		t.Fatalf("Host = %q, want example.com:8443", urlTarget.host)
	}
	if urlTarget.serverName != "example.com" {
		t.Fatalf("ServerName = %q, want example.com", urlTarget.serverName)
	}
	tr = newProbeTransport(nil, urlTarget, HTTPingOptions{})
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.ServerName != "example.com" {
		t.Fatalf("URL 覆盖时 ServerName 应为 example.com，实际 %+v", tr.TLSClientConfig)
	}
}

// TestHTTPingReusesSingleConnection 验证 HTTPing 全程只接受一条连接。
//
// 明文与 TLS 各一例，通过包装 net.Listener 统计 Accept 次数，确认请求阶段
// 复用拨号阶段建立的同一条连接。
func TestHTTPingReusesSingleConnection(t *testing.T) {
	for _, tlsMode := range []bool{false, true} {
		name := "明文"
		if tlsMode {
			name = "TLS"
		}
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, "colo=HKG\n")
			}))
			counting := &countingListener{Listener: srv.Listener}
			srv.Listener = counting
			if tlsMode {
				srv.StartTLS()
			} else {
				srv.Start()
			}
			defer srv.Close()

			host, port := hostPortFromURL(t, srv.URL)
			opts := HTTPingOptions{IP: host, Port: port, Timeout: 2 * time.Second, URL: srv.URL}
			if tlsMode {
				opts.TLSConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
			}
			if _, err := HTTPing(context.Background(), opts); err != nil {
				t.Fatalf("HTTPing 失败: %v", err)
			}
			if got := counting.accepted(); got != 1 {
				t.Fatalf("Accept 次数 = %d, want 1", got)
			}
		})
	}
}

// TestBuildProbeRequestError 直接覆盖 buildProbeRequest 的构造失败防御分支。
//
// 公开入口 parseHTTPProbeTarget 已校验 URL，正常路径不会触发该错误；这里用非法
// URL 转义直接调用内部函数，确定性覆盖错误包装逻辑。
func TestBuildProbeRequestError(t *testing.T) {
	target := httpProbeTarget{reqURL: "http://example.com/%zz", host: "example.com"}
	req, err := buildProbeRequest(context.Background(), target)
	if err == nil {
		t.Fatal("非法 URL 应返回错误")
	}
	if req != nil {
		t.Fatalf("出错时请求应为 nil，实际 %+v", req)
	}
}
