package netx

import (
	"context"
	"net"
	"time"
)

// Dialer 是可注入的 TCP 拨号器，零值即可使用。
//
// Timeout<=0 时使用 DefaultDialTimeout；Resolver 为 nil 时使用内置默认强制 DNS
// 解析器，绝不使用系统 DNS。DialContext 只读取自身字段、不修改状态，因此可并发
// 复用。
type Dialer struct {
	// Timeout 是单次拨号超时；<=0 使用 DefaultDialTimeout。
	Timeout time.Duration
	// Resolver 是可选的配置 DNS 解析器；nil 表示使用内置默认强制 DNS。
	Resolver *Resolver
}

// NewDialer 构造一个拨号器。timeout<=0 时后续按默认值处理。
func NewDialer(timeout time.Duration, r *Resolver) *Dialer {
	return &Dialer{Timeout: timeout, Resolver: r}
}

// DialContext 拨号到 addr。
//
// 始终使用 Resolver（为 nil 时使用内置默认强制 DNS）解析目标，绝不使用系统 DNS。
// nil 接收者按零值处理。context 取消/超时会原样返回错误。
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	timeout := DefaultDialTimeout
	var resolver *Resolver
	if d != nil {
		if d.Timeout > 0 {
			timeout = d.Timeout
		}
		resolver = d.Resolver
	}
	if resolver == nil {
		resolver = NewResolver(nil, true)
	}
	return resolver.DialContext(ctx, network, addr, timeout)
}
