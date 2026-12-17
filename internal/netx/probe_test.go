package netx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

// splitHostPort 解析 addr 为 host 与数字端口。
func splitHostPort(t *testing.T, addr string) (string, int) {
	t.Helper()
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("解析地址 %q 失败: %v", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("解析端口 %q 失败: %v", portStr, err)
	}
	return host, port
}

// hostPortFromURL 解析 HTTP URL 的主机与端口。
func hostPortFromURL(t *testing.T, rawURL string) (string, int) {
	t.Helper()
	parsed, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("解析 URL %q 失败: %v", rawURL, err)
	}
	return splitHostPort(t, parsed.Host)
}

// TestIsTLSPort 覆盖全部 TLS 端口与常见非 TLS 端口。
func TestIsTLSPort(t *testing.T) {
	tests := []struct {
		port int
		want bool
	}{
		{port: 443, want: true},
		{port: 2053, want: true},
		{port: 2083, want: true},
		{port: 2087, want: true},
		{port: 2096, want: true},
		{port: 8443, want: true},
		{port: 80, want: false},
		{port: 8080, want: false},
		{port: 0, want: false},
	}
	for _, tt := range tests {
		if got := IsTLSPort(tt.port); got != tt.want {
			t.Fatalf("IsTLSPort(%d) = %v, want %v", tt.port, got, tt.want)
		}
	}
}

// TestParseTraceAndDataCenter 覆盖正常、缺 colo、空 body、空行与含 "=" 的值。
func TestParseTraceAndDataCenter(t *testing.T) {
	tests := []struct {
		name     string
		body     string
		want     map[string]string
		wantColo string
		wantOK   bool
	}{
		{
			name:     "正常",
			body:     "colo=HKG\nip=1.1.1.1\n",
			want:     map[string]string{"colo": "HKG", "ip": "1.1.1.1"},
			wantColo: "HKG",
			wantOK:   true,
		},
		{
			name:   "缺 colo",
			body:   "ip=1.1.1.1\n",
			want:   map[string]string{"ip": "1.1.1.1"},
			wantOK: false,
		},
		{
			name:   "空 body",
			body:   "",
			want:   map[string]string{},
			wantOK: false,
		},
		{
			name:     "空行与含等号的值",
			body:     " colo = SJC \n\nfoo=bar=baz\nnoequals\n",
			want:     map[string]string{"colo": "SJC", "foo": "bar=baz"},
			wantColo: "SJC",
			wantOK:   true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ParseTrace(tt.body)
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("ParseTrace = %#v, want %#v", got, tt.want)
			}
			colo, ok := TraceDataCenter(tt.body)
			if colo != tt.wantColo || ok != tt.wantOK {
				t.Fatalf("TraceDataCenter = (%q, %v), want (%q, %v)", colo, ok, tt.wantColo, tt.wantOK)
			}
		})
	}
}

// TestTCPingSuccess 验证连通目标返回正耗时（显式 Timeout）。
func TestTCPingSuccess(t *testing.T) {
	ln := startLocalListener(t)
	host, port := splitHostPort(t, ln.Addr().String())
	d, err := TCPing(context.Background(), ProbeOptions{IP: host, Port: port, Timeout: time.Second})
	if err != nil {
		t.Fatalf("TCPing 失败: %v", err)
	}
	if d <= 0 {
		t.Fatalf("TCPing 耗时 = %v, want > 0", d)
	}
}

// TestTCPingDefaultTimeout 覆盖未传 Timeout 时使用 DefaultTimeout 的分支。
func TestTCPingDefaultTimeout(t *testing.T) {
	ln := startLocalListener(t)
	host, port := splitHostPort(t, ln.Addr().String())
	if _, err := TCPing(context.Background(), ProbeOptions{IP: host, Port: port}); err != nil {
		t.Fatalf("未传 Timeout 的 TCPing 失败: %v", err)
	}
}

// TestTCPingClosedPort 验证关闭端口返回错误。
func TestTCPingClosedPort(t *testing.T) {
	ln := startLocalListener(t)
	host, port := splitHostPort(t, ln.Addr().String())
	if err := ln.Close(); err != nil {
		t.Fatalf("关闭监听失败: %v", err)
	}
	if _, err := TCPing(context.Background(), ProbeOptions{IP: host, Port: port, Timeout: time.Second}); err == nil {
		t.Fatal("关闭端口应返回错误")
	}
}

// TestTCPingCanceled 验证已取消 context 返回 context.Canceled。
func TestTCPingCanceled(t *testing.T) {
	ln := startLocalListener(t)
	host, port := splitHostPort(t, ln.Addr().String())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := TCPing(ctx, ProbeOptions{IP: host, Port: port, Timeout: time.Second}); !errors.Is(err, context.Canceled) {
		t.Fatalf("应返回 context.Canceled，实际 %v", err)
	}
}

// TestProbeInvalidInput 覆盖空 IP 与非法端口在 TCPing/HTTPing 的校验分支。
func TestProbeInvalidInput(t *testing.T) {
	tests := []struct {
		name string
		ip   string
		port int
	}{
		{name: "空 IP", ip: "", port: 80},
		{name: "空白 IP", ip: "   ", port: 80},
		{name: "端口为 0", ip: "127.0.0.1", port: 0},
		{name: "端口越界", ip: "127.0.0.1", port: 70000},
	}
	for _, tt := range tests {
		t.Run("TCPing/"+tt.name, func(t *testing.T) {
			if _, err := TCPing(context.Background(), ProbeOptions{IP: tt.ip, Port: tt.port}); err == nil {
				t.Fatal("TCPing 应返回错误")
			}
		})
		t.Run("HTTPing/"+tt.name, func(t *testing.T) {
			if _, err := HTTPing(context.Background(), HTTPingOptions{IP: tt.ip, Port: tt.port}); err == nil {
				t.Fatal("HTTPing 应返回错误")
			}
		})
	}
}

// TestHTTPingPlainSuccess 验证明文探测成功并校验显式 Host/UA。
func TestHTTPingPlainSuccess(t *testing.T) {
	type capture struct {
		host  string
		ua    string
		close bool
	}
	ch := make(chan capture, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ch <- capture{host: r.Host, ua: r.Header.Get("User-Agent"), close: r.Close}
		_, _ = io.WriteString(w, "colo=HKG\nip=1.1.1.1\n")
	}))
	defer srv.Close()
	host, port := hostPortFromURL(t, srv.URL)

	d, err := HTTPing(context.Background(), HTTPingOptions{
		IP: host, Port: port, Timeout: 2 * time.Second, URL: srv.URL, Host: "custom.example",
	})
	if err != nil {
		t.Fatalf("HTTPing 失败: %v", err)
	}
	if d <= 0 {
		t.Fatalf("HTTPing 耗时 = %v, want > 0", d)
	}
	got := <-ch
	if got.host != "custom.example" {
		t.Fatalf("Host = %q, want custom.example", got.host)
	}
	if got.ua != "Mozilla/5.0" {
		t.Fatalf("User-Agent = %q, want Mozilla/5.0", got.ua)
	}
	// 客户端应设置 req.Close=true（不发 keep-alive），服务端据此看到 r.Close。
	if !got.close {
		t.Fatal("服务端 r.Close = false, want true（客户端应设置 req.Close=true）")
	}
}

// TestHTTPingDefaultHostFromURL 验证 URL 覆盖且未提供 Host 时 Host 头使用 url.Host（含端口）。
func TestHTTPingDefaultHostFromURL(t *testing.T) {
	ch := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ch <- r.Host
		_, _ = io.WriteString(w, "colo=HKG\n")
	}))
	defer srv.Close()
	host, port := hostPortFromURL(t, srv.URL)
	parsed, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("解析 URL %q 失败: %v", srv.URL, err)
	}

	if _, err := HTTPing(context.Background(), HTTPingOptions{
		IP: host, Port: port, Timeout: 2 * time.Second, URL: srv.URL,
	}); err != nil {
		t.Fatalf("HTTPing 失败: %v", err)
	}
	if got := <-ch; got != parsed.Host {
		t.Fatalf("默认 Host = %q, want %q", got, parsed.Host)
	}
}

// TestHTTPingDefaultTimeout 覆盖未传 Timeout 时使用 DefaultTimeout 的分支。
func TestHTTPingDefaultTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "colo=HKG\n")
	}))
	defer srv.Close()
	host, port := hostPortFromURL(t, srv.URL)
	if _, err := HTTPing(context.Background(), HTTPingOptions{IP: host, Port: port, URL: srv.URL}); err != nil {
		t.Fatalf("未传 Timeout 的 HTTPing 失败: %v", err)
	}
}

// TestHTTPingTLSSuccess 验证 TLS 探测成功（信任测试证书）。
func TestHTTPingTLSSuccess(t *testing.T) {
	type capture struct {
		tls   bool
		close bool
	}
	tlsCh := make(chan capture, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tlsCh <- capture{tls: r.TLS != nil, close: r.Close}
		_, _ = io.WriteString(w, "colo=SJC\n")
	}))
	defer srv.Close()
	host, port := hostPortFromURL(t, srv.URL)
	tlsCfg := srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()

	d, err := HTTPing(context.Background(), HTTPingOptions{
		IP: host, Port: port, Timeout: 2 * time.Second, URL: srv.URL, TLSConfig: tlsCfg,
	})
	if err != nil {
		t.Fatalf("TLS HTTPing 失败: %v", err)
	}
	if d <= 0 {
		t.Fatalf("TLS HTTPing 耗时 = %v, want > 0", d)
	}
	got := <-tlsCh
	if !got.tls {
		t.Fatal("服务端应收到 TLS 连接")
	}
	// TLS 路径同样应设置 req.Close=true。
	if !got.close {
		t.Fatal("服务端 r.Close = false, want true（客户端应设置 req.Close=true）")
	}
}

// TestHTTPingNon2xx 验证非 2xx 响应返回错误。
func TestHTTPingNon2xx(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	host, port := hostPortFromURL(t, srv.URL)
	if _, err := HTTPing(context.Background(), HTTPingOptions{
		IP: host, Port: port, Timeout: time.Second, URL: srv.URL,
	}); err == nil {
		t.Fatal("非 2xx 应返回错误")
	}
}

// TestHTTPingConnectFailure 验证连接失败返回错误。
func TestHTTPingConnectFailure(t *testing.T) {
	ln := startLocalListener(t)
	addr := ln.Addr().String()
	host, port := splitHostPort(t, addr)
	if err := ln.Close(); err != nil {
		t.Fatalf("关闭监听失败: %v", err)
	}
	traceURL := fmt.Sprintf("http://%s/cdn-cgi/trace", addr)
	if _, err := HTTPing(context.Background(), HTTPingOptions{
		IP: host, Port: port, Timeout: time.Second, URL: traceURL,
	}); err == nil {
		t.Fatal("连接失败应返回错误")
	}
}

// TestHTTPingCanceled 验证已取消 context 返回 context.Canceled。
func TestHTTPingCanceled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "colo=HKG\n")
	}))
	defer srv.Close()
	host, port := hostPortFromURL(t, srv.URL)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := HTTPing(ctx, HTTPingOptions{
		IP: host, Port: port, Timeout: time.Second, URL: srv.URL,
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("应返回 context.Canceled，实际 %v", err)
	}
}

// TestHTTPingURLWithoutScheme 验证 URL 覆盖但缺少 scheme 时返回错误。
func TestHTTPingURLWithoutScheme(t *testing.T) {
	if _, err := HTTPing(context.Background(), HTTPingOptions{
		IP: "127.0.0.1", Port: 8080, Timeout: time.Second, URL: "speed.cloudflare.com/cdn-cgi/trace",
	}); err == nil {
		t.Fatal("缺少 scheme 的 URL 应返回错误")
	}
}

// TestHTTPingInvalidURL 覆盖 url.Parse 失败与缺少主机名的 URL 分支。
func TestHTTPingInvalidURL(t *testing.T) {
	tests := []struct {
		name   string
		rawURL string
	}{
		{name: "含控制字符", rawURL: "http://exa\nmple.com/cdn-cgi/trace"},
		{name: "缺少主机名", rawURL: "https:///cdn-cgi/trace"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := HTTPing(context.Background(), HTTPingOptions{
				IP: "127.0.0.1", Port: 443, Timeout: time.Second, URL: tt.rawURL,
			}); err == nil {
				t.Fatal("非法 URL 应返回错误")
			}
		})
	}
}

// TestHTTPingDoFailure 覆盖拨号成功后请求阶段失败（服务端立即关闭连接）。
func TestHTTPingDoFailure(t *testing.T) {
	ln := startLocalListener(t)
	host, port := splitHostPort(t, ln.Addr().String())
	traceURL := fmt.Sprintf("http://%s/cdn-cgi/trace", ln.Addr().String())
	if _, err := HTTPing(context.Background(), HTTPingOptions{
		IP: host, Port: port, Timeout: time.Second, URL: traceURL,
	}); err == nil {
		t.Fatal("请求阶段连接被关闭应返回错误")
	}
}

// TestHTTPingBodyReadFailure 覆盖收到响应头后读取 body 失败的分支。
//
// 服务端 hijack 连接后声明 100 字节 Content-Length，只写少量 body 随即关闭，
// 使 io.ReadAll(io.LimitReader(...)) 在读取 body 时得到 EOF 提前结束的错误。
func TestHTTPingBodyReadFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			return
		}
		conn, buf, err := hj.Hijack()
		if err != nil {
			return
		}
		// 声明 100 字节 body 但只写少量后立即关闭，触发读取错误。
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort")
		_ = buf.Flush()
		_ = conn.Close()
	}))
	defer srv.Close()
	host, port := hostPortFromURL(t, srv.URL)
	_, err := HTTPing(context.Background(), HTTPingOptions{
		IP: host, Port: port, Timeout: 2 * time.Second, URL: srv.URL,
	})
	if err == nil {
		t.Fatal("读取 body 失败应返回错误")
	}
	if !strings.Contains(err.Error(), "读取响应失败") {
		t.Fatalf("错误应包含「读取响应失败」，确保命中 readErr 分支，实际: %v", err)
	}
}
