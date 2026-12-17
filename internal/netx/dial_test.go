package netx

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

// startLocalListener 启动 127.0.0.1 随机端口监听，并自动接受/关闭连接。
func startLocalListener(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听本地端口失败: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	return ln
}

// TestNewResolverEmpty 验证空服务器列表回退内置默认 DNS 且始终返回非 nil。
func TestNewResolverEmpty(t *testing.T) {
	for _, r := range []*Resolver{NewResolver(nil, false), NewResolver([]string{}, true)} {
		if r == nil || r.resolver == nil {
			t.Fatal("NewResolver 空列表应回退内置默认 DNS 并返回非 nil")
		}
	}
}

// TestDialerZeroValue 验证零值 Dialer 可拨号本地监听器。
func TestDialerZeroValue(t *testing.T) {
	ln := startLocalListener(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	conn, err := (&Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("零值 Dialer 拨号失败: %v", err)
	}
	_ = conn.Close()

	// nil 接收者按零值处理。
	conn, err = (*Dialer)(nil).DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("nil Dialer 拨号失败: %v", err)
	}
	_ = conn.Close()
}

// TestDialerCanceled 验证已取消的 context 返回取消错误。
func TestDialerCanceled(t *testing.T) {
	ln := startLocalListener(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (&Dialer{}).DialContext(ctx, "tcp", ln.Addr().String()); !errors.Is(err, context.Canceled) {
		t.Fatalf("已取消 context 应返回 context.Canceled，实际 %v", err)
	}
}

// TestDialerExpiredDeadline 验证过期 deadline 返回错误。
func TestDialerExpiredDeadline(t *testing.T) {
	ln := startLocalListener(t)
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if _, err := (&Dialer{}).DialContext(ctx, "tcp", ln.Addr().String()); err == nil {
		t.Fatal("过期 deadline 应返回错误")
	}
}

// TestResolverDialLocal 验证 Resolver 可拨号到 IP 字面量，forced 仅兼容保留。
func TestResolverDialLocal(t *testing.T) {
	ln := startLocalListener(t)
	for _, forced := range []bool{false, true} {
		r := NewResolver([]string{"1.1.1.1:53"}, forced)
		if r == nil {
			t.Fatalf("forced=%v 时 NewResolver 不应返回 nil", forced)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		conn, err := r.DialContext(ctx, "tcp", ln.Addr().String(), 0)
		cancel()
		if err != nil {
			t.Fatalf("forced=%v 拨号失败: %v", forced, err)
		}
		_ = conn.Close()
	}
}

// TestResolverNilDial 验证 nil Resolver 拨号返回错误。
func TestResolverNilDial(t *testing.T) {
	var r *Resolver
	if _, err := r.DialContext(context.Background(), "tcp", "127.0.0.1:1", time.Second); err == nil {
		t.Fatal("nil Resolver 应返回错误")
	}
}
