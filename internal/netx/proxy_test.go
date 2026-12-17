package netx

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestParseProxyURL 覆盖空值、各协议、socks5h 归一与各类非法输入。
func TestParseProxyURL(t *testing.T) {
	tests := []struct {
		name       string
		raw        string
		wantNil    bool
		wantScheme string
		wantHost   string
		wantUser   string
		wantErr    bool
	}{
		{name: "空字符串", raw: "", wantNil: true},
		{name: "仅空白", raw: "   ", wantNil: true},
		{name: "http", raw: "http://127.0.0.1:8080", wantScheme: "http", wantHost: "127.0.0.1:8080"},
		{name: "https", raw: "https://proxy.example.com:443", wantScheme: "https", wantHost: "proxy.example.com:443"},
		{name: "socks5", raw: "socks5://127.0.0.1:1080", wantScheme: "socks5", wantHost: "127.0.0.1:1080"},
		{name: "socks5h 归一", raw: "socks5h://127.0.0.1:1080", wantScheme: "socks5", wantHost: "127.0.0.1:1080"},
		{name: "带 userinfo", raw: "socks5://user:pass@127.0.0.1:1080", wantScheme: "socks5", wantHost: "127.0.0.1:1080", wantUser: "user"},
		{name: "前后空白", raw: "  http://127.0.0.1:8080  ", wantScheme: "http", wantHost: "127.0.0.1:8080"},
		{name: "缺协议头", raw: "127.0.0.1:1080", wantErr: true},
		{name: "缺主机", raw: "http://:8080", wantErr: true},
		{name: "缺端口", raw: "http://127.0.0.1", wantErr: true},
		{name: "不支持 scheme", raw: "ftp://127.0.0.1:21", wantErr: true},
		{name: "非法 URL", raw: "http://[::1", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseProxyURL(tt.raw)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("ParseProxyURL(%q) 应返回错误", tt.raw)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseProxyURL(%q) 返回意外错误: %v", tt.raw, err)
			}
			if tt.wantNil {
				if got != nil {
					t.Fatalf("ParseProxyURL(%q) = %v, want nil", tt.raw, got)
				}
				return
			}
			if got == nil {
				t.Fatalf("ParseProxyURL(%q) = nil, want 非 nil", tt.raw)
			}
			if got.Scheme != tt.wantScheme {
				t.Fatalf("scheme = %q, want %q", got.Scheme, tt.wantScheme)
			}
			if got.Host != tt.wantHost {
				t.Fatalf("host = %q, want %q", got.Host, tt.wantHost)
			}
			user := ""
			if got.User != nil {
				user = got.User.Username()
			}
			if user != tt.wantUser {
				t.Fatalf("user = %q, want %q", user, tt.wantUser)
			}
		})
	}
}

// TestParseProxyURLErrorRedactsCredentials 验证解析失败时错误串不回显原始
// URL/userinfo，确保代理密码不会泄露到日志或错误信息中。
func TestParseProxyURLErrorRedactsCredentials(t *testing.T) {
	const secret = "hunter2-secret"
	tests := []struct {
		name string
		raw  string
	}{
		{name: "非法转义", raw: "socks5://user:" + secret + "@127.0.0.1:1080/%zz"},
		{name: "含控制字符", raw: "http://user:" + secret + "@exa\nmple.com:8080"},
		// 无 @ 时 url.Parse 会把口令片段当成非法端口并回显，必须由固定文案遮挡。
		{name: "无 @ 口令成非法端口", raw: "socks5://user:" + secret},
		{name: "无 @ 口令进入端口", raw: "socks5://user:" + secret + "@127.0.0.1:" + secret + "1080"},
		{name: "口令含非法转义", raw: "socks5://user:pa%zz@127.0.0.1:1080"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseProxyURL(tt.raw)
			if err == nil {
				t.Fatalf("ParseProxyURL(%q) 应返回错误", tt.raw)
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("错误串泄露了密码 %q: %v", secret, err)
			}
			if strings.Contains(err.Error(), tt.raw) {
				t.Fatalf("错误串回显了原始 URL: %v", err)
			}
		})
	}
}

// clearProxyEnv 把全部代理环境变量置空，保证测试不受外部环境影响。
func clearProxyEnv(t *testing.T) {
	t.Helper()
	for _, key := range proxyEnvKeys() {
		t.Setenv(key, "")
	}
}

// TestProxyFromEnv 覆盖优先级、空值/非法值跳过、socks5h 归一与无变量。
func TestProxyFromEnv(t *testing.T) {
	t.Run("无变量返回 nil", func(t *testing.T) {
		clearProxyEnv(t)
		if got := ProxyFromEnv(); got != nil {
			t.Fatalf("ProxyFromEnv() = %v, want nil", got)
		}
	})

	t.Run("HTTPS_PROXY 优先", func(t *testing.T) {
		clearProxyEnv(t)
		t.Setenv("HTTPS_PROXY", "http://https-proxy:1")
		t.Setenv("HTTP_PROXY", "http://http-proxy:2")
		got := ProxyFromEnv()
		if got == nil || got.Host != "https-proxy:1" {
			t.Fatalf("ProxyFromEnv() = %v, want https-proxy:1", got)
		}
	})

	t.Run("HTTP_PROXY 优先于 ALL_PROXY", func(t *testing.T) {
		clearProxyEnv(t)
		t.Setenv("HTTP_PROXY", "http://http-proxy:2")
		t.Setenv("ALL_PROXY", "socks5://all-proxy:3")
		got := ProxyFromEnv()
		if got == nil || got.Host != "http-proxy:2" {
			t.Fatalf("ProxyFromEnv() = %v, want http-proxy:2", got)
		}
	})

	t.Run("小写变量生效", func(t *testing.T) {
		clearProxyEnv(t)
		t.Setenv("https_proxy", "http://lower-proxy:3")
		got := ProxyFromEnv()
		if got == nil || got.Host != "lower-proxy:3" {
			t.Fatalf("ProxyFromEnv() = %v, want lower-proxy:3", got)
		}
	})

	t.Run("空值跳过", func(t *testing.T) {
		clearProxyEnv(t)
		t.Setenv("HTTPS_PROXY", "   ")
		t.Setenv("HTTP_PROXY", "http://http-proxy:2")
		got := ProxyFromEnv()
		if got == nil || got.Host != "http-proxy:2" {
			t.Fatalf("ProxyFromEnv() = %v, want http-proxy:2", got)
		}
	})

	t.Run("非法值跳过", func(t *testing.T) {
		clearProxyEnv(t)
		t.Setenv("HTTPS_PROXY", "ftp://bad:1")
		t.Setenv("HTTP_PROXY", "http://http-proxy:2")
		got := ProxyFromEnv()
		if got == nil || got.Host != "http-proxy:2" {
			t.Fatalf("ProxyFromEnv() = %v, want http-proxy:2", got)
		}
	})

	t.Run("解析失败跳过", func(t *testing.T) {
		clearProxyEnv(t)
		t.Setenv("HTTPS_PROXY", "http://[::1")
		t.Setenv("HTTP_PROXY", "http://http-proxy:2")
		got := ProxyFromEnv()
		if got == nil || got.Host != "http-proxy:2" {
			t.Fatalf("ProxyFromEnv() = %v, want http-proxy:2", got)
		}
	})

	t.Run("socks5h 归一", func(t *testing.T) {
		clearProxyEnv(t)
		t.Setenv("ALL_PROXY", "socks5h://user:pass@127.0.0.1:1080")
		got := ProxyFromEnv()
		if got == nil || got.Scheme != "socks5" || got.Host != "127.0.0.1:1080" {
			t.Fatalf("ProxyFromEnv() = %v, want socks5://127.0.0.1:1080", got)
		}
	})
}

// TestMaskProxyURL 验证隐藏 userinfo 与 path，且 nil 返回空串。
func TestMaskProxyURL(t *testing.T) {
	if got := MaskProxyURL(nil); got != "" {
		t.Fatalf("MaskProxyURL(nil) = %q, want 空串", got)
	}
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{name: "带 userinfo 与 path", raw: "http://user:pass@proxy.example.com:8080/path", want: "http://proxy.example.com:8080"},
		{name: "socks5 带 userinfo", raw: "socks5://u:p@127.0.0.1:1080", want: "socks5://127.0.0.1:1080"},
		{name: "普通地址", raw: "https://proxy.example.com:443", want: "https://proxy.example.com:443"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, err := url.Parse(tt.raw)
			if err != nil {
				t.Fatalf("解析 URL %q 失败: %v", tt.raw, err)
			}
			if got := MaskProxyURL(u); got != tt.want {
				t.Fatalf("MaskProxyURL(%q) = %q, want %q", tt.raw, got, tt.want)
			}
		})
	}
}

// TestNewSOCKS5Dialer 覆盖 nil/错误 scheme 报错、socks5h 接受、合法构造与取消语义。
func TestNewSOCKS5Dialer(t *testing.T) {
	if _, err := NewSOCKS5Dialer(nil); err == nil {
		t.Fatal("nil URL 应返回错误")
	}
	httpURL, err := url.Parse("http://127.0.0.1:8080")
	if err != nil {
		t.Fatalf("解析 URL 失败: %v", err)
	}
	if _, err := NewSOCKS5Dialer(httpURL); err == nil {
		t.Fatal("非 socks5 scheme 应返回错误")
	}

	for _, raw := range []string{"socks5://:1080", "socks5h://:1080"} {
		t.Run("缺主机/"+raw, func(t *testing.T) {
			u, err := url.Parse(raw)
			if err != nil {
				t.Fatalf("解析 URL 失败: %v", err)
			}
			if _, err := NewSOCKS5Dialer(u); err == nil {
				t.Fatalf("NewSOCKS5Dialer(%q) 缺少主机应返回错误", raw)
			}
		})
	}
	for _, raw := range []string{"socks5://127.0.0.1", "socks5h://127.0.0.1"} {
		t.Run("缺端口/"+raw, func(t *testing.T) {
			u, err := url.Parse(raw)
			if err != nil {
				t.Fatalf("解析 URL 失败: %v", err)
			}
			if _, err := NewSOCKS5Dialer(u); err == nil {
				t.Fatalf("NewSOCKS5Dialer(%q) 缺少端口应返回错误", raw)
			}
		})
	}

	for _, raw := range []string{
		"socks5://user:pass@127.0.0.1:1080",
		"socks5h://user:pass@127.0.0.1:1080",
	} {
		t.Run(raw, func(t *testing.T) {
			socksURL, err := url.Parse(raw)
			if err != nil {
				t.Fatalf("解析 URL 失败: %v", err)
			}
			dialer, err := NewSOCKS5Dialer(socksURL)
			if err != nil {
				t.Fatalf("NewSOCKS5Dialer(%q) 失败: %v", raw, err)
			}
			if dialer == nil {
				t.Fatal("NewSOCKS5Dialer 返回 nil")
			}
		})
	}

	socksURL, err := url.Parse("socks5://127.0.0.1:1080")
	if err != nil {
		t.Fatalf("解析 URL 失败: %v", err)
	}
	dialer, err := NewSOCKS5Dialer(socksURL)
	if err != nil {
		t.Fatalf("NewSOCKS5Dialer 失败: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := dialer.DialContext(ctx, "tcp", "127.0.0.1:1"); !errors.Is(err, context.Canceled) {
		t.Fatalf("已取消 context 应返回 context.Canceled，实际 %v", err)
	}
}

// blockingDialer 仅实现 proxy.Dialer（故意不实现 ContextDialer），用于覆盖
// socks5ContextDialer 的 goroutine 回退分支。
//
// block 非 nil 时 Dial 阻塞到该通道关闭；called 记录 Dial 调用次数，便于断言
// 底层确实被调用。
type blockingDialer struct {
	conn   net.Conn
	err    error
	block  <-chan struct{}
	called int32
}

// Dial 返回预设的连接/错误；block 非 nil 时先等待其关闭再返回。
func (d *blockingDialer) Dial(_, _ string) (net.Conn, error) {
	atomic.AddInt32(&d.called, 1)
	if d.block != nil {
		<-d.block
	}
	return d.conn, d.err
}

// fakeConn 是最小 net.Conn，Close 时关闭 closed 通道用于确定性同步。
type fakeConn struct {
	closed chan struct{}
	once   sync.Once
}

// Read 恒返回 io.EOF。
func (c *fakeConn) Read([]byte) (int, error) { return 0, io.EOF }

// Write 丢弃数据并报告写入长度。
func (c *fakeConn) Write(b []byte) (int, error) { return len(b), nil }

// Close 保证 closed 通道只关闭一次。
func (c *fakeConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

// LocalAddr 返回 nil 占位地址。
func (c *fakeConn) LocalAddr() net.Addr { return nil }

// RemoteAddr 返回 nil 占位地址。
func (c *fakeConn) RemoteAddr() net.Addr { return nil }

// SetDeadline 为空实现。
func (c *fakeConn) SetDeadline(time.Time) error { return nil }

// SetReadDeadline 为空实现。
func (c *fakeConn) SetReadDeadline(time.Time) error { return nil }

// SetWriteDeadline 为空实现。
func (c *fakeConn) SetWriteDeadline(time.Time) error { return nil }

// TestSocks5ContextDialerFallbackSuccess 覆盖底层不支持 ContextDialer 时的成功路径。
func TestSocks5ContextDialerFallbackSuccess(t *testing.T) {
	conn := &fakeConn{closed: make(chan struct{})}
	fake := &blockingDialer{conn: conn}
	d := &socks5ContextDialer{dialer: fake}

	got, err := d.DialContext(context.Background(), "tcp", "ignored:0")
	if err != nil {
		t.Fatalf("回退拨号应成功: %v", err)
	}
	if got != net.Conn(conn) {
		t.Fatalf("返回连接 = %v, want 预设连接", got)
	}
	if atomic.LoadInt32(&fake.called) != 1 {
		t.Fatalf("底层 Dial 调用次数 = %d, want 1", fake.called)
	}
}

// TestSocks5ContextDialerFallbackCancel 覆盖 ctx 取消时回退分支的清理语义。
//
// ctx 预先取消，包装器应立即返回 context.Canceled，并在底层 Dial 迟到返回后
// 由清理 goroutine 关闭该连接，避免泄漏。
func TestSocks5ContextDialerFallbackCancel(t *testing.T) {
	conn := &fakeConn{closed: make(chan struct{})}
	release := make(chan struct{})
	fake := &blockingDialer{conn: conn, block: release}
	d := &socks5ContextDialer{dialer: fake}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got, err := d.DialContext(ctx, "tcp", "ignored:0")
	if got != nil {
		t.Fatalf("取消后应返回 nil 连接，实际 %v", got)
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("错误 = %v, want context.Canceled", err)
	}

	// 放行底层 Dial，清理 goroutine 收到结果后应关闭连接。
	close(release)
	select {
	case <-conn.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("取消后迟到的连接未被关闭，存在泄漏")
	}
}

// TestSocks5ContextDialerFallbackCancelImmediate 覆盖 ctx 已取消且底层 Dial
// 立即返回连接（结果与取消同时就绪）的情形：取消优先，返回 context.Canceled
// 且该连接被关闭。
func TestSocks5ContextDialerFallbackCancelImmediate(t *testing.T) {
	conn := &fakeConn{closed: make(chan struct{})}
	fake := &blockingDialer{conn: conn} // block 为 nil：Dial 立即返回连接。
	d := &socks5ContextDialer{dialer: fake}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got, err := d.DialContext(ctx, "tcp", "ignored:0")
	if got != nil {
		t.Fatalf("取消后应返回 nil 连接，实际 %v", got)
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("错误 = %v, want context.Canceled", err)
	}
	select {
	case <-conn.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("取消后立即返回的连接未被关闭")
	}
}

// canceledResultContext 是测试专用的 context.Context 实现：Done 返回 nil
// （该 select 分支永不就绪），但 Err 返回 context.Canceled。
//
// 它用于确定性地构造“结果先就绪、取消已生效”的时序，从而覆盖
// socks5ContextDialer 收到结果后再次检查 ctx.Err() 的防御分支。真实 context
// 的 Done 与 Err 始终保持一致，二者同时就绪时 select 会随机选择，无法稳定命中
// 该分支；此处的契约偏离仅用于白盒测试该防御逻辑。
type canceledResultContext struct{}

// Deadline 表示无截止时间。
func (canceledResultContext) Deadline() (time.Time, bool) { return time.Time{}, false }

// Done 返回 nil，使该 select 分支永不就绪。
func (canceledResultContext) Done() <-chan struct{} { return nil }

// Err 恒返回 context.Canceled。
func (canceledResultContext) Err() error { return context.Canceled }

// Value 无关联值。
func (canceledResultContext) Value(any) any { return nil }

// TestSocks5ContextDialerFallbackCancelAfterResult 确定性覆盖“先收到结果、再
// 发现 ctx 已取消”的分支：关闭已建立的连接并返回取消错误。
func TestSocks5ContextDialerFallbackCancelAfterResult(t *testing.T) {
	conn := &fakeConn{closed: make(chan struct{})}
	fake := &blockingDialer{conn: conn}
	d := &socks5ContextDialer{dialer: fake}

	got, err := d.DialContext(canceledResultContext{}, "tcp", "ignored:0")
	if got != nil {
		t.Fatalf("取消后应返回 nil 连接，实际 %v", got)
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("错误 = %v, want context.Canceled", err)
	}
	select {
	case <-conn.closed:
	default:
		t.Fatal("取消后结果连接应被立即关闭")
	}
}

// TestApplyProxyToTransportBasic 覆盖 nil transport、nil URL 与非法 scheme。
func TestApplyProxyToTransportBasic(t *testing.T) {
	t.Run("nil transport 报错", func(t *testing.T) {
		if err := ApplyProxyToTransport(nil, nil); err == nil {
			t.Fatal("nil transport 应返回错误")
		}
	})

	t.Run("nil URL 不改动", func(t *testing.T) {
		tr := &http.Transport{}
		if err := ApplyProxyToTransport(tr, nil); err != nil {
			t.Fatalf("ApplyProxyToTransport 失败: %v", err)
		}
		if tr.Proxy != nil || tr.DialContext != nil {
			t.Fatal("nil URL 不应改动 transport")
		}
	})

	t.Run("非法 scheme 报错且不变", func(t *testing.T) {
		u, err := url.Parse("ftp://127.0.0.1:21")
		if err != nil {
			t.Fatalf("解析 URL 失败: %v", err)
		}
		tr := &http.Transport{}
		if err := ApplyProxyToTransport(tr, u); err == nil {
			t.Fatal("非法 scheme 应返回错误")
		}
		if tr.Proxy != nil || tr.DialContext != nil {
			t.Fatal("非法 scheme 不应改动 transport")
		}
	})

	t.Run("socks5 缺端口报错且不变", func(t *testing.T) {
		u, err := url.Parse("socks5://127.0.0.1")
		if err != nil {
			t.Fatalf("解析 URL 失败: %v", err)
		}
		tr := &http.Transport{}
		if err := ApplyProxyToTransport(tr, u); err == nil {
			t.Fatal("socks5 缺少端口应返回错误")
		}
		if tr.Proxy != nil || tr.DialContext != nil {
			t.Fatal("构造失败不应改动 transport")
		}
	})
}

// TestApplyProxyToTransportHTTPSchemes 覆盖 http/https 均通过 t.Proxy 注入。
func TestApplyProxyToTransportHTTPSchemes(t *testing.T) {
	tests := []struct {
		name string
		raw  string
	}{
		{name: "http", raw: "http://127.0.0.1:8080"},
		{name: "https", raw: "https://proxy.example.com:443"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, err := ParseProxyURL(tt.raw)
			if err != nil {
				t.Fatalf("ParseProxyURL 失败: %v", err)
			}
			tr := &http.Transport{}
			if err := ApplyProxyToTransport(tr, u); err != nil {
				t.Fatalf("ApplyProxyToTransport 失败: %v", err)
			}
			if tr.Proxy == nil {
				t.Fatal("http/https 代理应设置 t.Proxy")
			}
			got, err := tr.Proxy(&http.Request{})
			if err != nil || got == nil || got.Host != u.Host {
				t.Fatalf("t.Proxy 返回 %v (err=%v), want host %s", got, err, u.Host)
			}
			if tr.DialContext != nil {
				t.Fatal("http/https 代理不应设置 t.DialContext")
			}
		})
	}
}

// TestApplyProxyToTransportSOCKS5 覆盖 socks5/socks5h 均清空 t.Proxy 并设置 t.DialContext。
func TestApplyProxyToTransportSOCKS5(t *testing.T) {
	for _, raw := range []string{"socks5://127.0.0.1:1080", "socks5h://127.0.0.1:1080"} {
		t.Run(raw, func(t *testing.T) {
			u, err := url.Parse(raw)
			if err != nil {
				t.Fatalf("解析 URL 失败: %v", err)
			}
			tr := &http.Transport{}
			if err := ApplyProxyToTransport(tr, u); err != nil {
				t.Fatalf("ApplyProxyToTransport 失败: %v", err)
			}
			if tr.Proxy != nil {
				t.Fatal("socks5/socks5h 代理应清空 t.Proxy")
			}
			if tr.DialContext == nil {
				t.Fatal("socks5/socks5h 代理应设置 t.DialContext")
			}
		})
	}
}

// startEchoServer 启动 127.0.0.1 上的回显服务器。
func startEchoServer(t *testing.T) (addr string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("启动回显服务器失败: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

// startSOCKS5Server 启动一个最小 SOCKS5 服务器，仅支持无认证 CONNECT。
//
// 用于验证 NewSOCKS5Dialer 的真实拨号路径。服务器在 t.Cleanup 时关闭监听。
func startSOCKS5Server(t *testing.T) (addr string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("启动 SOCKS5 服务器失败: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleSOCKS5Conn(conn)
		}
	}()
	return ln.Addr().String()
}

// readSOCKS5Greeting 读取客户端问候并返回其支持的方法列表。
func readSOCKS5Greeting(reader *bufio.Reader) ([]byte, bool) {
	version, err := reader.ReadByte()
	if err != nil || version != 0x05 {
		return nil, false
	}
	methodCount, err := reader.ReadByte()
	if err != nil {
		return nil, false
	}
	methods := make([]byte, int(methodCount))
	if _, err := io.ReadFull(reader, methods); err != nil {
		return nil, false
	}
	return methods, true
}

// serveSOCKS5Connect 在握手完成后读取 CONNECT 请求并双向转发到目标。
func serveSOCKS5Connect(conn net.Conn, reader *bufio.Reader) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(reader, header); err != nil {
		return
	}
	if header[0] != 0x05 || header[1] != 0x01 {
		return
	}
	host, ok := readSOCKS5Host(reader, header[3])
	if !ok {
		return
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(reader, portBuf); err != nil {
		return
	}
	port := int(portBuf[0])<<8 | int(portBuf[1])

	target, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 3*time.Second)
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer func() { _ = target.Close() }()

	// 成功应答，BND.ADDR/BND.PORT 固定为 0.0.0.0:0。
	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(target, reader)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(conn, target)
		done <- struct{}{}
	}()
	<-done
}

// handleSOCKS5Conn 完成 SOCKS5 无认证握手与 CONNECT 转发。
func handleSOCKS5Conn(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	reader := bufio.NewReader(conn)
	if _, ok := readSOCKS5Greeting(reader); !ok {
		return
	}
	// 选择无认证方式 0x00。
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	serveSOCKS5Connect(conn, reader)
}

// socks5Credential 记录认证服务器实际收到的用户名/密码，供测试断言。
type socks5Credential struct {
	user string
	pass string
}

// startSOCKS5AuthServer 启动要求用户名/密码认证（method 0x02）的最小 SOCKS5
// 服务器。wantUser/wantPass 为期望凭据：正确凭据可继续 CONNECT，错误凭据在
// 子协商阶段被拒绝。
//
// 返回监听地址与一个缓冲通道：每次收到客户端凭据都会尝试写入该通道（非阻塞），
// 让测试能断言服务器侧实际观测到的值。监听在 t.Cleanup 时关闭。
func startSOCKS5AuthServer(t *testing.T, wantUser, wantPass string) (addr string, seen <-chan socks5Credential) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("启动 SOCKS5 认证服务器失败: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	seenCh := make(chan socks5Credential, 4)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleSOCKS5AuthConn(conn, wantUser, wantPass, seenCh)
		}
	}()
	return ln.Addr().String(), seenCh
}

// handleSOCKS5AuthConn 完成 SOCKS5 用户名/密码子协商，成功后转发 CONNECT。
// 收到的凭据会非阻塞写入 seen，便于测试观测。
func handleSOCKS5AuthConn(conn net.Conn, wantUser, wantPass string, seen chan<- socks5Credential) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	reader := bufio.NewReader(conn)
	if _, ok := readSOCKS5Greeting(reader); !ok {
		return
	}
	// 强制选择用户名/密码方式 0x02，驱动客户端进入 RFC 1929 子协商。
	if _, err := conn.Write([]byte{0x05, 0x02}); err != nil {
		return
	}
	user, pass, ok := readSOCKS5Credentials(reader)
	if !ok {
		return
	}
	select {
	case seen <- socks5Credential{user: user, pass: pass}:
	default:
	}
	if user != wantUser || pass != wantPass {
		// 认证失败应答：VER=0x01, STATUS=0x01。
		_, _ = conn.Write([]byte{0x01, 0x01})
		return
	}
	// 认证成功应答：VER=0x01, STATUS=0x00。
	if _, err := conn.Write([]byte{0x01, 0x00}); err != nil {
		return
	}
	serveSOCKS5Connect(conn, reader)
}

// readSOCKS5Credentials 读取 RFC 1929 用户名/密码子协商报文。
func readSOCKS5Credentials(reader *bufio.Reader) (user, pass string, ok bool) {
	version, err := reader.ReadByte()
	if err != nil || version != 0x01 {
		return "", "", false
	}
	ulen, err := reader.ReadByte()
	if err != nil {
		return "", "", false
	}
	userBuf := make([]byte, int(ulen))
	if _, err := io.ReadFull(reader, userBuf); err != nil {
		return "", "", false
	}
	plen, err := reader.ReadByte()
	if err != nil {
		return "", "", false
	}
	passBuf := make([]byte, int(plen))
	if _, err := io.ReadFull(reader, passBuf); err != nil {
		return "", "", false
	}
	return string(userBuf), string(passBuf), true
}

// readSOCKS5Host 按 ATYP 读取目标主机（IPv4/域名/IPv6）。
func readSOCKS5Host(reader *bufio.Reader, atyp byte) (string, bool) {
	switch atyp {
	case 0x01:
		buf := make([]byte, 4)
		if _, err := io.ReadFull(reader, buf); err != nil {
			return "", false
		}
		return net.IP(buf).String(), true
	case 0x03:
		length, err := reader.ReadByte()
		if err != nil {
			return "", false
		}
		buf := make([]byte, int(length))
		if _, err := io.ReadFull(reader, buf); err != nil {
			return "", false
		}
		return string(buf), true
	case 0x04:
		buf := make([]byte, 16)
		if _, err := io.ReadFull(reader, buf); err != nil {
			return "", false
		}
		return net.IP(buf).String(), true
	default:
		return "", false
	}
}

// TestSOCKS5DialerRealDial 经最小 SOCKS5 服务器拨号到本地回显服务并校验往返。
func TestSOCKS5DialerRealDial(t *testing.T) {
	echoAddr := startEchoServer(t)
	socksAddr := startSOCKS5Server(t)

	u, err := ParseProxyURL("socks5://" + socksAddr)
	if err != nil {
		t.Fatalf("ParseProxyURL 失败: %v", err)
	}
	dialer, err := NewSOCKS5Dialer(u)
	if err != nil {
		t.Fatalf("NewSOCKS5Dialer 失败: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := dialer.DialContext(ctx, "tcp", echoAddr)
	if err != nil {
		t.Fatalf("经 SOCKS5 拨号失败: %v", err)
	}
	defer func() { _ = conn.Close() }()

	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("写入失败: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("读取回显失败: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("回显 = %q, want ping", buf)
	}
}

// TestSOCKS5DialerAuth 验证用户名/密码认证（RFC 1929）编码：正确凭据可完成
// 握手与数据转发；错误凭据会被认证服务器拒绝，且客户端 Dial 返回错误。
//
// 每个子用例使用独立认证服务器，避免串扰，并断言服务器侧实际收到的凭据值，
// 以确认认证编码正确。
func TestSOCKS5DialerAuth(t *testing.T) {
	echoAddr := startEchoServer(t)

	t.Run("正确凭据", func(t *testing.T) {
		socksAddr, seen := startSOCKS5AuthServer(t, "user", "pass")
		u, err := url.Parse("socks5://user:pass@" + socksAddr)
		if err != nil {
			t.Fatalf("解析 URL 失败: %v", err)
		}
		dialer, err := NewSOCKS5Dialer(u)
		if err != nil {
			t.Fatalf("NewSOCKS5Dialer 失败: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := dialer.DialContext(ctx, "tcp", echoAddr)
		if err != nil {
			t.Fatalf("正确凭据应握手成功: %v", err)
		}
		defer func() { _ = conn.Close() }()

		assertObservedCredential(t, seen, "user", "pass")

		payload := []byte("auth")
		if _, err := conn.Write(payload); err != nil {
			t.Fatalf("写入失败: %v", err)
		}
		buf := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatalf("读取回显失败: %v", err)
		}
		if string(buf) != string(payload) {
			t.Fatalf("回显 = %q, want %q", buf, payload)
		}
	})

	t.Run("错误凭据", func(t *testing.T) {
		socksAddr, seen := startSOCKS5AuthServer(t, "user", "pass")
		u, err := url.Parse("socks5://user:wrong@" + socksAddr)
		if err != nil {
			t.Fatalf("解析 URL 失败: %v", err)
		}
		dialer, err := NewSOCKS5Dialer(u)
		if err != nil {
			t.Fatalf("NewSOCKS5Dialer 失败: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := dialer.DialContext(ctx, "tcp", echoAddr); err == nil {
			t.Fatal("错误凭据应握手失败")
		} else if !strings.Contains(err.Error(), "authentication") {
			t.Fatalf("错误应含认证失败语义，实际: %v", err)
		}

		// 服务器应确实收到客户端发送的错误密码，证明认证编码生效。
		assertObservedCredential(t, seen, "user", "wrong")
	})
}

// assertObservedCredential 等待并断言认证服务器观测到的凭据等于 wantUser/wantPass。
func assertObservedCredential(t *testing.T, seen <-chan socks5Credential, wantUser, wantPass string) {
	t.Helper()
	select {
	case got := <-seen:
		if got.user != wantUser || got.pass != wantPass {
			t.Fatalf("服务器收到凭据 = %+v, want user=%q pass=%q", got, wantUser, wantPass)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("认证服务器未收到凭据")
	}
}
