package netx

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// packTestDNSResponse 针对查询构造 DNS 响应：A 查询返回 127.0.0.1，其余类型
// 返回空答案（RCode 成功），足以让 Go 纯 Go 解析器完成解析。
func packTestDNSResponse(query *dnsmessage.Message) ([]byte, error) {
	response := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 query.ID,
			Response:           true,
			RecursionAvailable: true,
		},
	}
	for _, q := range query.Questions {
		response.Questions = append(response.Questions, q)
		if q.Type == dnsmessage.TypeA {
			response.Answers = append(response.Answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{
					Name:  q.Name,
					Type:  dnsmessage.TypeA,
					Class: dnsmessage.ClassINET,
					TTL:   60,
				},
				Body: &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}},
			})
		}
	}
	return response.Pack()
}

// startDNSTestServer 在 127.0.0.1 上启动一个最小 UDP DNS 服务器。
//
// 返回监听地址与收到的查询计数；连接在 t.Cleanup 时关闭，服务 goroutine 随
// 连接关闭退出。
func startDNSTestServer(t *testing.T) (addr string, queryCount *int32) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("启动 DNS 测试服务器失败: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	count := new(int32)
	go func() {
		buf := make([]byte, 1500)
		for {
			n, peer, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			var query dnsmessage.Message
			if err := query.Unpack(buf[:n]); err != nil {
				continue
			}
			packed, err := packTestDNSResponse(&query)
			if err != nil {
				continue
			}
			atomic.AddInt32(count, 1)
			_, _ = conn.WriteTo(packed, peer)
		}
	}()
	return conn.LocalAddr().String(), count
}

// startTCPDNSTestServer 在 127.0.0.1 上启动一个仅 TCP 的假 DNS 服务器。
//
// 按 RFC 1035 的 2 字节长度前缀收发 DNS 消息，用于验证 resolver 的 UDP 失败后
// TCP 回退分支。返回监听地址与收到的查询计数。
func startTCPDNSTestServer(t *testing.T) (addr string, queryCount *int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("启动 TCP DNS 测试服务器失败: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	count := new(int32)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveTCPDNSConn(conn, count)
		}
	}()
	return ln.Addr().String(), count
}

// serveTCPDNSConn 处理单个 TCP DNS 连接上的长度前缀请求/响应。
func serveTCPDNSConn(conn net.Conn, count *int32) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	for {
		var lengthBuf [2]byte
		if _, err := io.ReadFull(conn, lengthBuf[:]); err != nil {
			return
		}
		size := int(binary.BigEndian.Uint16(lengthBuf[:]))
		if size == 0 {
			return
		}
		body := make([]byte, size)
		if _, err := io.ReadFull(conn, body); err != nil {
			return
		}
		var query dnsmessage.Message
		if err := query.Unpack(body); err != nil {
			return
		}
		packed, err := packTestDNSResponse(&query)
		if err != nil {
			return
		}
		atomic.AddInt32(count, 1)
		out := make([]byte, 2+len(packed))
		binary.BigEndian.PutUint16(out[:2], uint16(len(packed)))
		copy(out[2:], packed)
		if _, err := conn.Write(out); err != nil {
			return
		}
	}
}

// exchangeDNSTCP 在 conn 上以长度前缀格式完成一次 A 查询并校验有答案。
func exchangeDNSTCP(conn net.Conn, host string) error {
	name, err := dnsmessage.NewName(host + ".")
	if err != nil {
		return err
	}
	query := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 1, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  name,
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		}},
	}
	packed, err := query.Pack()
	if err != nil {
		return err
	}
	out := make([]byte, 2+len(packed))
	binary.BigEndian.PutUint16(out[:2], uint16(len(packed)))
	copy(out[2:], packed)
	if _, err := conn.Write(out); err != nil {
		return err
	}
	var lengthBuf [2]byte
	if _, err := io.ReadFull(conn, lengthBuf[:]); err != nil {
		return err
	}
	size := int(binary.BigEndian.Uint16(lengthBuf[:]))
	body := make([]byte, size)
	if _, err := io.ReadFull(conn, body); err != nil {
		return err
	}
	var response dnsmessage.Message
	if err := response.Unpack(body); err != nil {
		return err
	}
	if len(response.Answers) == 0 {
		return errors.New("DNS 响应无答案")
	}
	return nil
}

// dialResolved 用给定 Resolver 解析并拨号到 host:tcpPort。
func dialResolved(t *testing.T, r *Resolver, host string, tcpPort int) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := r.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(tcpPort)), 5*time.Second)
	if err != nil {
		return err
	}
	return conn.Close()
}

// TestResolverForcedCustomDNS 验证 forced 模式直接使用自定义 DNS。
func TestResolverForcedCustomDNS(t *testing.T) {
	dnsAddr, queries := startDNSTestServer(t)
	ln := startLocalListener(t)
	_, port := splitHostPort(t, ln.Addr().String())

	r := NewResolver([]string{dnsAddr}, true)
	if err := dialResolved(t, r, "cfdata.test", port); err != nil {
		t.Fatalf("forced 模式拨号失败: %v", err)
	}
	if atomic.LoadInt32(queries) == 0 {
		t.Fatal("forced 模式未到达自定义 DNS 服务器")
	}
}

// TestResolverAlwaysUsesCustomDNS 验证 forced=false 时仍只使用自定义 DNS，不读取
// 系统 DNS；即使系统解析器被人为注入失败也不影响结果。
func TestResolverAlwaysUsesCustomDNS(t *testing.T) {
	dnsAddr, queries := startDNSTestServer(t)
	ln := startLocalListener(t)
	_, port := splitHostPort(t, ln.Addr().String())

	original := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(context.Context, string, string) (net.Conn, error) {
			return nil, &net.DNSError{Err: "injected system failure", Name: "system", IsNotFound: true}
		},
	}
	t.Cleanup(func() { net.DefaultResolver = original })

	r := NewResolver([]string{dnsAddr}, false)
	if err := dialResolved(t, r, "custom.test", port); err != nil {
		t.Fatalf("forced=false 时也应只走自定义 DNS: %v", err)
	}
	if atomic.LoadInt32(queries) == 0 {
		t.Fatal("未到达自定义 DNS 服务器")
	}
}

// TestResolverMultiServerPolling 验证首个服务器失败后轮询到第二个。
func TestResolverMultiServerPolling(t *testing.T) {
	dnsAddr, queries := startDNSTestServer(t)
	ln := startLocalListener(t)
	_, port := splitHostPort(t, ln.Addr().String())

	// 127.0.0.1:99999 端口非法，UDP/TCP 拨号均必然失败。
	r := NewResolver([]string{"127.0.0.1:99999", dnsAddr}, true)
	if err := dialResolved(t, r, "multi.test", port); err != nil {
		t.Fatalf("首个服务器失败后应轮询到第二个: %v", err)
	}
	if atomic.LoadInt32(queries) == 0 {
		t.Fatal("第二个 DNS 服务器未收到查询")
	}
}

// TestResolverUDPFailureFallsBackToTCP 覆盖 UDP 拨号失败后显式 TCP 回退分支。
//
// 用 udp6 网络拨 IPv4 地址制造 UDP 拨号失败（地址族不匹配），迫使代码走
// dialer.DialContext(ctx, "tcp", server) 分支；TCP 侧仅监听 TCP 的假 DNS
// 按长度前缀收发消息。随后在同一连接上完成一次 DNS 交换，证明回退得到的连接
// 可用。
func TestResolverUDPFailureFallsBackToTCP(t *testing.T) {
	dnsAddr, queries := startTCPDNSTestServer(t)
	r := NewResolver([]string{dnsAddr}, true)
	if r == nil {
		t.Fatal("NewResolver 不应返回 nil")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := r.resolver.Dial(ctx, "udp6", dnsAddr)
	if err != nil {
		t.Fatalf("UDP 失败后应回退 TCP: %v", err)
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if err := exchangeDNSTCP(conn, "tcpfallback.test"); err != nil {
		t.Fatalf("TCP DNS 交换失败: %v", err)
	}
	if atomic.LoadInt32(queries) == 0 {
		t.Fatal("TCP DNS 服务器未收到查询")
	}
}

// closedLoopbackAddr 返回一个绑定过又立即关闭的 127.0.0.1 TCP 地址。
//
// 该端口大概率无监听者，TCP 连接会失败（多数平台为 connection refused）；相比
// 99999 这类越界端口，不会因端口解析错误而掩盖真实的拨号失败路径。
func closedLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听临时端口失败: %v", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("关闭临时监听失败: %v", err)
	}
	return addr
}

// TestResolverAllServersUnreachable 覆盖全部服务器失败的 errors.Join 聚合分支。
//
// 使用真实已关闭的 127.0.0.1 端口，并以 udp6 拨 IPv4 地址制造 UDP 地址族失败，
// 迫使代码对每个服务器依次尝试 UDP→TCP 后继续轮询，最终聚合所有错误。直接
// 调用底层 Dial 以取得未经 resolver 再包装的聚合错误，断言其支持多重 Unwrap
// 且包含两个服务器地址；再做一次端到端拨号确认整体失败。
func TestResolverAllServersUnreachable(t *testing.T) {
	addr1 := closedLoopbackAddr(t)
	addr2 := closedLoopbackAddr(t)
	r := NewResolver([]string{addr1, addr2}, true)
	if r == nil {
		t.Fatal("NewResolver 不应返回 nil")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := r.resolver.Dial(ctx, "udp6", "ignored:53")
	if err == nil {
		t.Fatal("全部服务器不可达时应返回错误")
	}
	joined, ok := err.(interface{ Unwrap() []error })
	if !ok {
		t.Fatalf("错误应支持多重 Unwrap（errors.Join），实际 %T: %v", err, err)
	}
	if n := len(joined.Unwrap()); n < 2 {
		t.Fatalf("聚合错误数 = %d, want >= 2", n)
	}
	msg := err.Error()
	if !strings.Contains(msg, addr1) || !strings.Contains(msg, addr2) {
		t.Fatalf("聚合错误应含两个服务器地址 %s、%s，实际: %v", addr1, addr2, msg)
	}
	// 各平台拨号失败文案不同（如 Windows 不一定含 "connection refused"），
	// 故改用平台无关的结构断言：聚合错误链中应存在 *net.OpError。
	// errors.As 支持 errors.Join 的多重 Unwrap，可深入聚合子错误。
	var opErr *net.OpError
	if !errors.As(err, &opErr) {
		t.Fatalf("聚合错误链应包含 *net.OpError，实际 %T: %v", err, err)
	}

	if err := dialResolved(t, r, "unreachable.test", 80); err == nil {
		t.Fatal("端到端拨号在全部服务器不可达时应返回错误")
	}
}

// TestDialerWithResolver 验证 NewDialer 与 Dialer{Resolver} 两种构造方式。
func TestDialerWithResolver(t *testing.T) {
	dnsAddr, _ := startDNSTestServer(t)
	ln := startLocalListener(t)
	_, port := splitHostPort(t, ln.Addr().String())
	addr := net.JoinHostPort("dialer.test", strconv.Itoa(port))

	dialers := map[string]*Dialer{
		"NewDialer":        NewDialer(5*time.Second, NewResolver([]string{dnsAddr}, true)),
		"Dialer{Resolver}": {Resolver: NewResolver([]string{dnsAddr}, true)},
	}
	for name, d := range dialers {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			conn, err := d.DialContext(ctx, "tcp", addr)
			if err != nil {
				t.Fatalf("%s 拨号失败: %v", name, err)
			}
			_ = conn.Close()
		})
	}
}

// TestNewResolverCopiesServers 验证构造后不依赖调用方切片。
func TestNewResolverCopiesServers(t *testing.T) {
	dnsAddr, queries := startDNSTestServer(t)
	ln := startLocalListener(t)
	_, port := splitHostPort(t, ln.Addr().String())

	servers := NormalizeDNSServers(dnsAddr)
	r := NewResolver(servers, true)
	// 篡改调用方切片；若未复制，解析会转到非法端口而失败。
	for i := range servers {
		servers[i] = "127.0.0.1:99999"
	}
	if err := dialResolved(t, r, "copy.test", port); err != nil {
		t.Fatalf("构造后不应依赖调用方切片: %v", err)
	}
	if atomic.LoadInt32(queries) == 0 {
		t.Fatal("原始 DNS 服务器未收到查询")
	}
}

// TestNewResolverAllBlankFallback 验证全空白服务器列表回退内置默认 DNS。
//
// 临时把 defaultDNSServers 指向本地假 DNS 服务器以验证回退路径确实使用内置
// 默认列表，避免测试访问外网；测试串行执行，结束时恢复原列表。
func TestNewResolverAllBlankFallback(t *testing.T) {
	dnsAddr, queries := startDNSTestServer(t)
	original := defaultDNSServers
	defaultDNSServers = []string{dnsAddr}
	t.Cleanup(func() { defaultDNSServers = original })

	for _, forced := range []bool{false, true} {
		r := NewResolver([]string{"  ", "\t", ""}, forced)
		if r == nil || r.resolver == nil {
			t.Fatalf("forced=%v 全空白列表应回退内置默认 DNS 并返回非 nil", forced)
		}
		ln := startLocalListener(t)
		_, port := splitHostPort(t, ln.Addr().String())
		before := atomic.LoadInt32(queries)
		if err := dialResolved(t, r, "allblank.test", port); err != nil {
			t.Fatalf("forced=%v 回退内置默认 DNS 拨号失败: %v", forced, err)
		}
		if atomic.LoadInt32(queries) == before {
			t.Fatalf("forced=%v 未查询内置默认 DNS 服务器", forced)
		}
	}
}
