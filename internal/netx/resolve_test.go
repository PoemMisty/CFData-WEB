package netx

import (
	"context"
	"errors"
	"net"
	"reflect"
	"sync/atomic"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// startMultiADNSServer 启动返回多个 A 记录的本地 UDP DNS 服务器。
//
// 用于验证 ResolveHost 的多地址、去重与 maxIPs 截断行为。ips 中的地址按顺序
// 作为 A 记录返回；AAAA 查询返回空答案。连接在 t.Cleanup 关闭。
func startMultiADNSServer(t *testing.T, ips []string) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("启动多记录 DNS 测试服务器失败: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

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
			resp := dnsmessage.Message{
				Header: dnsmessage.Header{
					ID:                 query.ID,
					Response:           true,
					RecursionAvailable: true,
				},
			}
			for _, q := range query.Questions {
				resp.Questions = append(resp.Questions, q)
				if q.Type != dnsmessage.TypeA {
					continue
				}
				for _, ipStr := range ips {
					v4 := net.ParseIP(ipStr).To4()
					if v4 == nil {
						continue
					}
					var a [4]byte
					copy(a[:], v4)
					resp.Answers = append(resp.Answers, dnsmessage.Resource{
						Header: dnsmessage.ResourceHeader{
							Name:  q.Name,
							Type:  dnsmessage.TypeA,
							Class: dnsmessage.ClassINET,
							TTL:   60,
						},
						Body: &dnsmessage.AResource{A: a},
					})
				}
			}
			packed, err := resp.Pack()
			if err != nil {
				continue
			}
			_, _ = conn.WriteTo(packed, peer)
		}
	}()
	return conn.LocalAddr().String()
}

// TestResolveHostIPLiteral 验证 IP 字面量直接返回自身（含 maxIPs 截断与空白）。
func TestResolveHostIPLiteral(t *testing.T) {
	for _, host := range []string{"1.2.3.4", "  1.2.3.4  ", "::1"} {
		got, err := ResolveHost(context.Background(), nil, host, 0)
		if err != nil {
			t.Fatalf("ResolveHost(%q) 失败: %v", host, err)
		}
		if len(got) != 1 {
			t.Fatalf("ResolveHost(%q) = %v, want 单元素", host, got)
		}
	}
	// maxIPs=1 对字面量不改变结果。
	got, err := ResolveHost(context.Background(), nil, "1.2.3.4", 1)
	if err != nil || len(got) != 1 || got[0] != "1.2.3.4" {
		t.Fatalf("ResolveHost 字面量 = (%v, %v), want ([1.2.3.4], nil)", got, err)
	}
}

// TestResolveHostDefaultDNS 验证 Dialer.Resolver 为 nil 时使用内置默认强制 DNS。
//
// 临时替换 defaultDNSServers 指向本地假 DNS 服务器，避免访问外网并证明未读取
// 系统 DNS；测试串行执行，结束时恢复。
func TestResolveHostDefaultDNS(t *testing.T) {
	addr, queries := startDNSTestServer(t)
	original := defaultDNSServers
	defaultDNSServers = []string{addr}
	t.Cleanup(func() { defaultDNSServers = original })

	got, err := ResolveHost(context.Background(), nil, "default.test", 0)
	if err != nil {
		t.Fatalf("ResolveHost(默认 DNS) 失败: %v", err)
	}
	if len(got) == 0 || got[0] != "127.0.0.1" {
		t.Fatalf("ResolveHost = %v, want 含 127.0.0.1", got)
	}
	if atomic.LoadInt32(queries) == 0 {
		t.Fatal("未查询内置默认 DNS 服务器")
	}
}

// TestResolveHostMaxIPs 验证多地址解析、顺序保持与 maxIPs 截断。
func TestResolveHostMaxIPs(t *testing.T) {
	addr := startMultiADNSServer(t, []string{"127.0.0.1", "127.0.0.2"})
	d := &Dialer{Resolver: NewResolver([]string{addr}, true)}

	all, err := ResolveHost(context.Background(), d, "multi.test", 0)
	if err != nil {
		t.Fatalf("ResolveHost 不限制失败: %v", err)
	}
	if len(all) != 2 {
		t.Fatalf("不限制结果 = %v, want 2 个地址", all)
	}
	if all[0] != "127.0.0.1" || all[1] != "127.0.0.2" {
		t.Fatalf("结果顺序 = %v, want [127.0.0.1 127.0.0.2]", all)
	}

	limited, err := ResolveHost(context.Background(), d, "multi.test", 1)
	if err != nil {
		t.Fatalf("ResolveHost 截断失败: %v", err)
	}
	if len(limited) != 1 || limited[0] != "127.0.0.1" {
		t.Fatalf("maxIPs=1 结果 = %v, want [127.0.0.1]", limited)
	}
}

// TestResolveHostEmpty 验证空主机名返回错误。
func TestResolveHostEmpty(t *testing.T) {
	if _, err := ResolveHost(context.Background(), nil, "   ", 0); err == nil {
		t.Fatal("空主机名应返回错误")
	}
}

// TestResolverLookupHostForced 验证强制模式下直接使用自定义 DNS。
func TestResolverLookupHostForced(t *testing.T) {
	addr, queries := startDNSTestServer(t)
	r := NewResolver([]string{addr}, true)
	got, err := r.LookupHost(context.Background(), "forced.test")
	if err != nil {
		t.Fatalf("LookupHost 失败: %v", err)
	}
	if len(got) == 0 || got[0] != "127.0.0.1" {
		t.Fatalf("LookupHost = %v, want 含 127.0.0.1", got)
	}
	if atomic.LoadInt32(queries) == 0 {
		t.Fatal("强制模式应查询自定义 DNS 服务器")
	}
}

// TestResolverLookupHostEmpty 覆盖空主机名、nil/未初始化 Resolver 的错误语义。
func TestResolverLookupHostEmpty(t *testing.T) {
	ctx := context.Background()
	if _, err := (&Resolver{}).LookupHost(ctx, "x.test"); err == nil {
		t.Fatal("未初始化 Resolver 应返回错误")
	} else if errors.Is(err, ErrNoDNSServers) {
		// ErrNoDNSServers 已弃用：全平台强制 DNS 后不再返回；此处确保未初始化
		// Resolver 走底层错误而非遗留哨兵。
		t.Fatalf("未初始化 Resolver 不应再返回 ErrNoDNSServers: %v", err)
	}
	var nilR *Resolver
	if _, err := nilR.LookupHost(ctx, "x.test"); err == nil {
		t.Fatal("nil Resolver 应返回错误")
	}
	empty := NewResolver([]string{"  "}, false)
	if empty == nil {
		t.Fatal("全空白服务器列表应回退默认 DNS 而非返回 nil")
	}
	if _, err := empty.LookupHost(ctx, "  "); err == nil {
		t.Fatal("空主机名应返回错误")
	}
}

// TestResolverLookupHostAlwaysCustom 验证无论 forced 取值都查询自定义 DNS，且
// 不依赖系统 DNS。
func TestResolverLookupHostAlwaysCustom(t *testing.T) {
	addr, queries := startDNSTestServer(t)
	for _, forced := range []bool{false, true} {
		before := atomic.LoadInt32(queries)
		r := NewResolver([]string{addr}, forced)
		got, err := r.LookupHost(context.Background(), "always.test")
		if err != nil {
			t.Fatalf("forced=%v LookupHost 失败: %v", forced, err)
		}
		if len(got) == 0 || got[0] != "127.0.0.1" {
			t.Fatalf("forced=%v LookupHost = %v, want 含 127.0.0.1", forced, got)
		}
		if atomic.LoadInt32(queries) == before {
			t.Fatalf("forced=%v 未查询自定义 DNS", forced)
		}
	}
}

// TestResolverLookupHostErrorNoFallback 验证自定义 DNS 失败直接返回错误，不回退
// 系统 DNS。
func TestResolverLookupHostErrorNoFallback(t *testing.T) {
	r := NewResolver([]string{"127.0.0.1:99999"}, false)
	if _, err := r.LookupHost(context.Background(), "fail.test"); err == nil {
		t.Fatal("自定义 DNS 不可用时 LookupHost 应返回错误")
	}
}

// TestResolveHostDedup 验证假 DNS 返回重复 A 记录时 ResolveHost 去重且保序。
func TestResolveHostDedup(t *testing.T) {
	addr := startMultiADNSServer(t, []string{"127.0.0.1", "127.0.0.2", "127.0.0.1"})
	d := &Dialer{Resolver: NewResolver([]string{addr}, true)}
	got, err := ResolveHost(context.Background(), d, "dup.test", 0)
	if err != nil {
		t.Fatalf("ResolveHost 失败: %v", err)
	}
	want := []string{"127.0.0.1", "127.0.0.2"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("去重结果 = %v, want %v", got, want)
	}
}

// TestResolveHostResolverError 验证自定义 Resolver 的解析错误被返回且不回退。
func TestResolveHostResolverError(t *testing.T) {
	// 非法端口使自定义 DNS 拨号确定性失败，无需外部 DNS。
	resolver := NewResolver([]string{"127.0.0.1:99999"}, false)
	d := &Dialer{Resolver: resolver}
	got, err := ResolveHost(context.Background(), d, "error.test", 4)
	if err == nil {
		t.Fatal("自定义 Resolver 失败时应返回错误")
	}
	if got != nil {
		t.Fatalf("出错时不应返回地址，实际 %v", got)
	}
}

// TestDedupeStrings 验证按首次出现顺序去重。
func TestDedupeStrings(t *testing.T) {
	tests := []struct {
		name string
		in   []string
		want []string
	}{
		{name: "nil", in: nil, want: nil},
		{name: "单元素", in: []string{"a"}, want: []string{"a"}},
		{name: "重复且保序", in: []string{"a", "b", "a", "c", "b"}, want: []string{"a", "b", "c"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := dedupeStrings(tt.in); !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("dedupeStrings(%v) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}
