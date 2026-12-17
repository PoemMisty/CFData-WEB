package speed

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/netx"
)

// hostPortFromURL 从 URL 中提取 host 与端口。
func hostPortFromURL(t *testing.T, raw string) (string, int) {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("解析 URL 失败: %v", err)
	}
	port, err := strconv.Atoi(parsed.Port())
	if err != nil {
		t.Fatalf("解析端口失败: %v", err)
	}
	return parsed.Hostname(), port
}

// TestMeasureSuccessTLS 验证 TLS 下载成功、MBps>0 且文本格式正确。
func TestMeasureSuccessTLS(t *testing.T) {
	payload := make([]byte, 256*1024)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()
	host, port := hostPortFromURL(t, srv.URL)
	cfg := srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()

	m, err := Measure(context.Background(), Options{
		IP: host, Port: port, URL: srv.URL, EnableTLS: true, TLSConfig: cfg,
		Window: 2 * time.Second, MaxBytes: -1, Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("Measure 失败: %v", err)
	}
	if m.Failure != nil {
		t.Fatalf("不应失败: %+v", m.Failure)
	}
	if !m.Tested || m.MBps <= 0 {
		t.Fatalf("Tested=%v MBps=%v, want true 与 >0", m.Tested, m.MBps)
	}
	if !strings.HasSuffix(m.Text, "MB/s") {
		t.Fatalf("Text = %q, want 以 MB/s 结尾", m.Text)
	}
	if m.Qualified {
		t.Fatal("单点 Measure 不应设置 Qualified")
	}
}

// TestMeasureTLSConfigInjected 验证注入的 TLSConfig 被采用且不被修改。
func TestMeasureTLSConfigInjected(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, 64*1024))
	}))
	defer srv.Close()
	host, port := hostPortFromURL(t, srv.URL)

	var verified atomic.Bool
	cfg := &tls.Config{
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func([][]byte, [][]*x509.Certificate) error {
			verified.Store(true)
			return nil
		},
	}
	m, err := Measure(context.Background(), Options{
		IP: host, Port: port, URL: srv.URL, EnableTLS: true, TLSConfig: cfg,
		Window: 2 * time.Second, MaxBytes: -1, Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("Measure 失败: %v", err)
	}
	if m.Failure != nil {
		t.Fatalf("注入配置应成功，实际失败: %+v", m.Failure)
	}
	if !verified.Load() {
		t.Fatal("注入的 VerifyPeerCertificate 未被调用，说明未采用注入配置")
	}
	if cfg.ServerName != "" {
		t.Fatalf("调用方 TLSConfig 被修改: ServerName=%q", cfg.ServerName)
	}
}

// TestMeasureTLSDefaultConfig 验证 TLSConfig 为 nil 时使用默认配置（自签证书失败）。
func TestMeasureTLSDefaultConfig(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, 1024))
	}))
	defer srv.Close()
	host, port := hostPortFromURL(t, srv.URL)

	m, err := Measure(context.Background(), Options{
		IP: host, Port: port, URL: srv.URL, EnableTLS: true,
		Window: 2 * time.Second, Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("Measure 返回意外 error: %v", err)
	}
	if m.Failure == nil || m.Failure.Reason != ReasonConnect {
		t.Fatalf("自签证书在默认配置下应握手失败，实际 %+v", m.Failure)
	}
}

// TestMeasureStatusReasons 验证 429 与其它非 2xx 的分类。
func TestMeasureStatusReasons(t *testing.T) {
	tests := []struct {
		name       string
		status     int
		wantReason string
		wantText   string
	}{
		{name: "429 限速", status: http.StatusTooManyRequests, wantReason: ReasonRateLimited, wantText: "测速失败（速率限制）"},
		{name: "500 服务端错误", status: http.StatusInternalServerError, wantReason: ReasonHTTPStatus, wantText: "测速失败"},
		{name: "404 未找到", status: http.StatusNotFound, wantReason: ReasonHTTPStatus, wantText: "测速失败"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tt.status)
			}))
			defer srv.Close()
			host, port := hostPortFromURL(t, srv.URL)
			m, err := Measure(context.Background(), Options{
				IP: host, Port: port, URL: srv.URL, Window: time.Second, Timeout: 3 * time.Second,
			})
			if err != nil {
				t.Fatalf("Measure 返回意外 error: %v", err)
			}
			if m.Failure == nil || m.Failure.Reason != tt.wantReason || m.Failure.StatusCode != tt.status {
				t.Fatalf("Failure = %+v, want reason=%q status=%d", m.Failure, tt.wantReason, tt.status)
			}
			if m.Text != tt.wantText {
				t.Fatalf("Text = %q, want %q", m.Text, tt.wantText)
			}
		})
	}
}

// TestMeasureNoData 验证 200 但空响应体归类 no_data。
func TestMeasureNoData(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	host, port := hostPortFromURL(t, srv.URL)
	m, err := Measure(context.Background(), Options{
		IP: host, Port: port, URL: srv.URL, Window: time.Second, Timeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("Measure 返回意外 error: %v", err)
	}
	if m.Failure == nil || m.Failure.Reason != ReasonNoData {
		t.Fatalf("Failure = %+v, want no_data", m.Failure)
	}
}

// TestMeasureConnectFailed 用注入 dial 确定性触发连接失败。
func TestMeasureConnectFailed(t *testing.T) {
	opts := Options{
		IP: "127.0.0.1", Port: 443, URL: "https://speed.example/down",
		Window: time.Second, Timeout: 3 * time.Second,
		dial: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("dial boom")
		},
	}
	m, err := Measure(context.Background(), opts)
	if err != nil {
		t.Fatalf("Measure 返回意外 error: %v", err)
	}
	if m.Failure == nil || m.Failure.Reason != ReasonConnect {
		t.Fatalf("Failure = %+v, want connect_failed", m.Failure)
	}
}

// TestMeasureURLParseFailed 验证非法 URL（缺 host）归类 url_parse_failed。
//
// 空/auto 已由入口 ResolveURL 回退默认地址，故这里用缺失 host 的非法输入覆盖
// 解析失败分支。
func TestMeasureURLParseFailed(t *testing.T) {
	m, err := Measure(context.Background(), Options{IP: "127.0.0.1", Port: 443, URL: "https:///"})
	if err != nil {
		t.Fatalf("URL 解析失败应返回 nil error，实际 %v", err)
	}
	if m.Failure == nil || m.Failure.Reason != ReasonURLParse {
		t.Fatalf("Failure = %+v, want url_parse_failed", m.Failure)
	}
}

// TestMeasureAutoURL 验证空/auto URL 在入口回退 DefaultURL 并可正常测速。
//
// 固定拨号忽略 URL host，故用本地服务器承接请求；断言服务端收到的 Host 为默认地址
// 的 host，证明 ResolveURL 生效且拨号固定到被测 ip:port。
func TestMeasureAutoURL(t *testing.T) {
	for _, raw := range []string{"", "auto", "自动选择"} {
		t.Run("raw="+raw, func(t *testing.T) {
			gotHost := make(chan string, 1)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotHost <- r.Host
				_, _ = w.Write(make([]byte, 32*1024))
			}))
			defer srv.Close()
			host, port := hostPortFromURL(t, srv.URL)
			resolved, err := ParseURL(DefaultURL, "http")
			if err != nil {
				t.Fatalf("解析 DefaultURL 失败: %v", err)
			}
			m, err := Measure(context.Background(), Options{
				IP: host, Port: port, URL: raw, EnableTLS: false,
				Window: time.Second, MaxBytes: -1, Timeout: 3 * time.Second,
			})
			if err != nil || m.Failure != nil {
				t.Fatalf("默认地址测速失败: m=%+v err=%v", m, err)
			}
			if m.MBps <= 0 || !m.Tested {
				t.Fatalf("Tested=%v MBps=%v, want true/>0", m.Tested, m.MBps)
			}
			if got := <-gotHost; got != resolved.Host {
				t.Fatalf("服务端 Host = %q, want %q", got, resolved.Host)
			}
		})
	}
}

// TestMeasureFixedDialAndHeaders 验证拨号固定到被测 ip:port、Host/UA/Accept-Encoding 正确。
//
// URL host 故意用 speed.invalid（不可解析），若实现按 URL host 拨号则必然失败；成功
// 即证明拨号固定到 Options.IP:Port。有限 body（1MiB）在 1s 窗口内读完，MBps 至少应
// 达到 已知字节/窗口 的一半（近似下界，容忍停止开销与调度）。
func TestMeasureFixedDialAndHeaders(t *testing.T) {
	const payloadSize = 1 << 20
	payload := make([]byte, payloadSize)
	var gotHost, gotUA, gotAE string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost, gotUA, gotAE = r.Host, r.UserAgent(), r.Header.Get("Accept-Encoding")
		_, _ = w.Write(payload)
	}))
	defer srv.Close()
	host, port := hostPortFromURL(t, srv.URL)

	const window = time.Second
	m, err := Measure(context.Background(), Options{
		IP: host, Port: port, URL: "http://speed.invalid/down",
		Window: window, MaxBytes: -1, Timeout: 3 * time.Second,
	})
	if err != nil || m.Failure != nil {
		t.Fatalf("固定拨号测速失败: m=%+v err=%v", m, err)
	}
	if gotHost != "speed.invalid" {
		t.Fatalf("服务端 Host = %q, want speed.invalid", gotHost)
	}
	if gotUA != "Mozilla/5.0" {
		t.Fatalf("User-Agent = %q", gotUA)
	}
	if gotAE != "identity" {
		t.Fatalf("Accept-Encoding = %q, want identity", gotAE)
	}
	lowerBound := float64(payloadSize) / window.Seconds() / 1024 / 1024 / 2
	if m.MBps < lowerBound {
		t.Fatalf("MBps = %.4f, want >= %.4f（已知字节/窗口近似）", m.MBps, lowerBound)
	}
	if m.Text != fmt.Sprintf("%.2fMB/s", m.MBps) {
		t.Fatalf("Text = %q 与 MBps 不一致", m.Text)
	}
}

// TestMeasureInvalidParams 验证 IP/端口非法返回 error。
func TestMeasureInvalidParams(t *testing.T) {
	tests := []struct {
		name string
		opts Options
	}{
		{name: "空 IP", opts: Options{IP: "  ", Port: 443, URL: DefaultURL}},
		{name: "端口 0", opts: Options{IP: "127.0.0.1", Port: 0, URL: DefaultURL}},
		{name: "端口越界", opts: Options{IP: "127.0.0.1", Port: 70000, URL: DefaultURL}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Measure(context.Background(), tt.opts); err == nil {
				t.Fatal("期望参数错误，实际 nil")
			}
		})
	}
}

// TestMeasurePreCanceled 验证调用前已取消的 ctx 返回 canceled 与 ctx.Err()。
func TestMeasurePreCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m, err := Measure(ctx, Options{
		IP: "127.0.0.1", Port: 443, URL: "https://speed.example/down",
		Window: time.Second, Timeout: 3 * time.Second,
		dial: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("unreachable")
		},
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("错误 = %v, want context.Canceled", err)
	}
	if m.Failure == nil || m.Failure.Reason != ReasonCanceled {
		t.Fatalf("Failure = %+v, want canceled", m.Failure)
	}
	if m.Tested || m.Text != "" || SpeedStatus(m.Text, 1) != speedStatusUntested {
		t.Fatalf("取消项应未测试且文本为空: %+v", m)
	}
}

// TestMeasureDownloadFailed 用截断响应构造非 EOF 读错误，验证 download_failed。
func TestMeasureDownloadFailed(t *testing.T) {
	host, port := startTruncatedServer(t)
	m, err := Measure(context.Background(), Options{
		IP: host, Port: port, URL: "http://" + net.JoinHostPort(host, strconv.Itoa(port)) + "/",
		Window: 2 * time.Second, Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("Measure 返回意外 error: %v", err)
	}
	if m.Failure == nil || m.Failure.Reason != ReasonDownload {
		t.Fatalf("Failure = %+v, want download_failed", m.Failure)
	}
}

// startTruncatedServer 启动只读请求头、声明较大 Content-Length 但提前断开的原始服务器。
func startTruncatedServer(t *testing.T) (string, int) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听失败: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		drainRequestHead(bufio.NewReader(conn))
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n"))
		_, _ = conn.Write([]byte("short"))
	}()
	addr := listener.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
}

// drainRequestHead 读取并丢弃 HTTP 请求头。
func drainRequestHead(reader *bufio.Reader) {
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		if line == "\r\n" || line == "\n" {
			return
		}
	}
}

// infiniteBody 持续返回数据，直到 Close 后返回 EOF。
type infiniteBody struct {
	closed atomic.Bool
}

// Read 持续填充 p 返回满读；Close 后返回 EOF。
func (b *infiniteBody) Read(p []byte) (int, error) {
	if b.closed.Load() {
		return 0, io.EOF
	}
	for i := range p {
		p[i] = 'x'
	}
	return len(p), nil
}

// Close 标记关闭。
func (b *infiniteBody) Close() error {
	b.closed.Store(true)
	return nil
}

// blockingBody 首次返回少量数据，随后阻塞直到 Close。
type blockingBody struct {
	second      chan struct{}
	release     chan struct{}
	served      atomic.Bool
	secondOnce  sync.Once
	releaseOnce sync.Once
}

// newBlockingBody 构造阻塞 body。
func newBlockingBody() *blockingBody {
	return &blockingBody{second: make(chan struct{}), release: make(chan struct{})}
}

// Read 首次返回 "hello"，第二次进入时关闭 second 并阻塞直到 Close 再返回 EOF。
//
// second 在返回首块数据之后才关闭，因此测试收到 second 时首块数据必已送入通道
// （发送先于第二次 Read），消除“取消早于首块入队”的竞态。
func (b *blockingBody) Read(p []byte) (int, error) {
	if !b.served.Swap(true) {
		copy(p, []byte("hello"))
		return 5, nil
	}
	b.secondOnce.Do(func() { close(b.second) })
	<-b.release
	return 0, io.EOF
}

// Close 解除 Read 阻塞，只生效一次。
func (b *blockingBody) Close() error {
	b.releaseOnce.Do(func() { close(b.release) })
	return nil
}

// errorBody 每次读取都返回固定错误。
type errorBody struct {
	err error
}

// Read 返回预设错误。
func (b *errorBody) Read([]byte) (int, error) { return 0, b.err }

// Close 无副作用。
func (b *errorBody) Close() error { return nil }

// TestReadWindowedWindowStop 验证窗口到期返回 nil 且已统计部分字节。
func TestReadWindowedWindowStop(t *testing.T) {
	body := &infiniteBody{}
	total, err := readWindowed(context.Background(), body, 40*time.Millisecond, -1)
	if err != nil {
		t.Fatalf("窗口停止不应返回错误: %v", err)
	}
	if total <= 0 {
		t.Fatalf("total = %d, want >0", total)
	}
}

// TestReadWindowedMaxBytesStop 验证达到字节上限即停止。
func TestReadWindowedMaxBytesStop(t *testing.T) {
	body := &infiniteBody{}
	const maxBytes = 64 * 1024
	total, err := readWindowed(context.Background(), body, time.Hour, maxBytes)
	if err != nil {
		t.Fatalf("字节上限停止不应返回错误: %v", err)
	}
	if total < maxBytes {
		t.Fatalf("total = %d, want >= %d", total, maxBytes)
	}
}

// TestReadWindowedCancel 验证 ctx 取消后读协程退出且返回 ctx.Err()。
func TestReadWindowedCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	body := newBlockingBody()
	type outcome struct {
		total int64
		err   error
	}
	done := make(chan outcome, 1)
	go func() {
		total, err := readWindowed(ctx, body, time.Hour, -1)
		done <- outcome{total: total, err: err}
	}()
	<-body.second
	cancel()
	select {
	case got := <-done:
		if !errors.Is(got.err, context.Canceled) {
			t.Fatalf("错误 = %v, want context.Canceled", got.err)
		}
		if got.total < 5 {
			t.Fatalf("total = %d, want >=5", got.total)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("取消后 readWindowed 未退出（疑似 goroutine 泄漏）")
	}
}

// TestReadWindowedReadError 验证非 EOF 读错误被返回。
func TestReadWindowedReadError(t *testing.T) {
	sentinel := errors.New("read boom")
	body := &errorBody{err: sentinel}
	total, err := readWindowed(context.Background(), body, time.Second, -1)
	if !errors.Is(err, sentinel) {
		t.Fatalf("错误 = %v, want sentinel", err)
	}
	if total != 0 {
		t.Fatalf("total = %d, want 0", total)
	}
}

// 说明：ReasonDuration（duration<=0）依赖 time.Since 返回非正值，正常单调时钟下
// 不可确定性触发；需注入可控时钟才能覆盖，故不纳入离线用例，也不计为覆盖缺口。

// TestMeasureWithDialer 验证注入 netx.Dialer 时仍固定拨号到被测 ip:port 并成功。
func TestMeasureWithDialer(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, 32*1024))
	}))
	defer srv.Close()
	host, port := hostPortFromURL(t, srv.URL)
	cfg := srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()

	m, err := Measure(context.Background(), Options{
		IP: host, Port: port, URL: srv.URL, EnableTLS: true, TLSConfig: cfg,
		Dialer: netx.NewDialer(2*time.Second, nil),
		Window: 2 * time.Second, MaxBytes: -1, Timeout: 5 * time.Second,
	})
	if err != nil || m.Failure != nil {
		t.Fatalf("注入 Dialer 测速失败: m=%+v err=%v", m, err)
	}
}

// TestFailureErrorAndText 验证 Failure 的文本与日志方法。
func TestFailureErrorAndText(t *testing.T) {
	rate := &Failure{Reason: ReasonRateLimited, StatusCode: 429, Detail: "status=429"}
	if !strings.Contains(rate.Error(), ReasonRateLimited) || !strings.Contains(rate.Error(), "429") {
		t.Fatalf("Error 缺少信息: %q", rate.Error())
	}
	if rate.Text() != "测速失败（速率限制）" {
		t.Fatalf("Text = %q", rate.Text())
	}
	other := &Failure{Reason: ReasonConnect, Detail: "dial"}
	if other.Text() != "测速失败" {
		t.Fatalf("Text = %q", other.Text())
	}
	var nilFailure *Failure
	if nilFailure.Error() != "" || nilFailure.Text() != "测速失败" {
		t.Fatalf("nil Failure 行为异常")
	}
	bare := &Failure{Reason: ReasonConnect}
	if bare.Error() != "speed: "+ReasonConnect {
		t.Fatalf("无 detail 的 Error = %q", bare.Error())
	}
}
