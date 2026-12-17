package netx

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// traceBody 是测试用的标准 trace 响应体。
const traceBody = "colo=HKG\nloc=HK\nip=1.2.3.4\n"

// TestFetchTracePlainSuccess 验证明文 trace 抓取返回 TTFB、状态码、完整 body 与解析结果。
func TestFetchTracePlainSuccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, traceBody)
	}))
	defer srv.Close()
	host, port := hostPortFromURL(t, srv.URL)

	res, err := FetchTrace(context.Background(), TraceOptions{
		IP: host, Port: port, Timeout: 2 * time.Second, URL: srv.URL,
	})
	if err != nil {
		t.Fatalf("FetchTrace 失败: %v", err)
	}
	if res.Latency <= 0 {
		t.Fatalf("Latency = %v, want > 0", res.Latency)
	}
	// DialLatency 应为 TCP 握手耗时；它与 Latency（TTFB）独立，只要求成功建立。
	if res.DialLatency <= 0 {
		t.Fatalf("DialLatency = %v, want > 0", res.DialLatency)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("StatusCode = %d, want 200", res.StatusCode)
	}
	if res.Body != traceBody {
		t.Fatalf("Body = %q, want %q", res.Body, traceBody)
	}
	if got := res.Trace["colo"]; got != "HKG" {
		t.Fatalf("Trace[colo] = %q, want HKG", got)
	}
	if got := res.Trace["ip"]; got != "1.2.3.4" {
		t.Fatalf("Trace[ip] = %q, want 1.2.3.4", got)
	}
}

// TestFetchTraceTLSSuccess 验证 TLS trace 抓取成功（信任测试证书）。
func TestFetchTraceTLSSuccess(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, traceBody)
	}))
	defer srv.Close()
	host, port := hostPortFromURL(t, srv.URL)
	tlsCfg := srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()

	res, err := FetchTrace(context.Background(), TraceOptions{
		IP: host, Port: port, Timeout: 2 * time.Second, URL: srv.URL, TLSConfig: tlsCfg,
	})
	if err != nil {
		t.Fatalf("TLS FetchTrace 失败: %v", err)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("StatusCode = %d, want 200", res.StatusCode)
	}
	if got := res.Trace["colo"]; got != "HKG" {
		t.Fatalf("Trace[colo] = %q, want HKG", got)
	}
}

// TestFetchTraceNon2xx 验证非 2xx 时同时返回带状态码的结果与错误。
func TestFetchTraceNon2xx(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	host, port := hostPortFromURL(t, srv.URL)

	res, err := FetchTrace(context.Background(), TraceOptions{
		IP: host, Port: port, Timeout: time.Second, URL: srv.URL,
	})
	if err == nil {
		t.Fatal("非 2xx 应返回错误")
	}
	if res == nil {
		t.Fatal("非 2xx 仍应返回带状态码的结果")
	}
	if res.StatusCode != http.StatusInternalServerError {
		t.Fatalf("StatusCode = %d, want 500", res.StatusCode)
	}
	if res.Trace != nil {
		t.Fatalf("非 2xx 不应填充 Trace，实际 %#v", res.Trace)
	}
}

// TestFetchTraceCustomURLHost 验证自定义 URL 与 Host 头透传到服务端。
func TestFetchTraceCustomURLHost(t *testing.T) {
	ch := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ch <- r.Host
		_, _ = io.WriteString(w, traceBody)
	}))
	defer srv.Close()
	host, port := hostPortFromURL(t, srv.URL)

	if _, err := FetchTrace(context.Background(), TraceOptions{
		IP: host, Port: port, Timeout: 2 * time.Second, URL: srv.URL, Host: "custom.example",
	}); err != nil {
		t.Fatalf("FetchTrace 失败: %v", err)
	}
	if got := <-ch; got != "custom.example" {
		t.Fatalf("Host = %q, want custom.example", got)
	}
}

// TestFetchTraceTimeout 验证整体超时生效并返回错误。
func TestFetchTraceTimeout(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		// 阻塞到请求 context 结束（客户端超时会触发），避免测试卡住。
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer srv.Close()
	defer close(release)
	host, port := hostPortFromURL(t, srv.URL)

	if _, err := FetchTrace(context.Background(), TraceOptions{
		IP: host, Port: port, Timeout: 100 * time.Millisecond, URL: srv.URL,
	}); err == nil {
		t.Fatal("超时应返回错误")
	}
}

// TestFetchTraceInvalidInput 覆盖空 IP 与非法端口校验。
func TestFetchTraceInvalidInput(t *testing.T) {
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
		t.Run(tt.name, func(t *testing.T) {
			if _, err := FetchTrace(context.Background(), TraceOptions{IP: tt.ip, Port: tt.port}); err == nil {
				t.Fatal("非法输入应返回错误")
			}
		})
	}
}

// TestFetchTraceInvalidURL 覆盖 URL 缺少 scheme 与缺少主机名的错误分支。
func TestFetchTraceInvalidURL(t *testing.T) {
	tests := []struct {
		name   string
		rawURL string
	}{
		{name: "缺少 scheme", rawURL: "speed.cloudflare.com/cdn-cgi/trace"},
		{name: "缺少主机名", rawURL: "https:///cdn-cgi/trace"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := FetchTrace(context.Background(), TraceOptions{
				IP: "127.0.0.1", Port: 443, Timeout: time.Second, URL: tt.rawURL,
			}); err == nil {
				t.Fatal("非法 URL 应返回错误")
			}
		})
	}
}

// TestFetchTraceCanceled 验证已取消 context 返回 context.Canceled。
func TestFetchTraceCanceled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, traceBody)
	}))
	defer srv.Close()
	host, port := hostPortFromURL(t, srv.URL)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := FetchTrace(ctx, TraceOptions{IP: host, Port: port, Timeout: time.Second, URL: srv.URL})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("应返回 context.Canceled，实际 %v", err)
	}
}

// TestFetchTraceBodyTruncated 验证 body 读取上限 4096 字节。
func TestFetchTraceBodyTruncated(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, strings.Repeat("a", 5000))
	}))
	defer srv.Close()
	host, port := hostPortFromURL(t, srv.URL)
	res, err := FetchTrace(context.Background(), TraceOptions{
		IP: host, Port: port, Timeout: 2 * time.Second, URL: srv.URL,
	})
	if err != nil {
		t.Fatalf("FetchTrace 失败: %v", err)
	}
	if len(res.Body) != 4096 {
		t.Fatalf("Body 长度 = %d, want 4096", len(res.Body))
	}
}

// TestFetchTraceDefaultTimeout 验证 Timeout<=0 时使用默认超时并可成功抓取。
func TestFetchTraceDefaultTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, traceBody)
	}))
	defer srv.Close()
	host, port := hostPortFromURL(t, srv.URL)

	res, err := FetchTrace(context.Background(), TraceOptions{
		IP: host, Port: port, URL: srv.URL, // Timeout 省略，走默认值
	})
	if err != nil {
		t.Fatalf("FetchTrace 默认超时失败: %v", err)
	}
	if res.StatusCode != http.StatusOK || res.Latency <= 0 {
		t.Fatalf("结果异常: status=%d latency=%v", res.StatusCode, res.Latency)
	}
	if got := res.Trace["colo"]; got != "HKG" {
		t.Fatalf("Trace[colo] = %q, want HKG", got)
	}
}
