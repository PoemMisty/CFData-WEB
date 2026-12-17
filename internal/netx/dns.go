package netx

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"
)

// defaultDNSServers 是配置为空时使用的内置强制 DNS 服务器列表。
//
// 与 config.DefaultDNS 保持一致：223.5.5.5 与 8.8.8.8。列表为只读切片，调用方
// 不得修改；每次构造解析器时复制到局部切片，避免共享可变状态。
var defaultDNSServers = []string{"223.5.5.5:53", "8.8.8.8:53"}

// ErrNoDNSServers 保留用于兼容旧的错误判定。
//
// Deprecated: 自全平台强制配置 DNS 起，空列表会自动回退内置默认 DNS 而不再返回
// 该错误；真正的 DNS 查询失败会返回底层 resolver 错误（通常是 *net.DNSError）。
// 该哨兵仅为兼容既有引用保留，新代码不应依赖或返回它。
var ErrNoDNSServers = errors.New("netx: 自定义 DNS 服务器列表为空")

// Resolver 封装强制使用配置 DNS 的解析器。
//
// 语义：所有 DialContext/LookupHost 始终使用 servers 中的 DNS 服务器，不再读取
// 系统 DNS，也不做“系统优先/失败回退”。servers 在构造时过滤空白并复制；过滤后
// 为空时回退 defaultDNSServers。forced 参数仅为兼容旧调用签名保留，不再影响
// 行为。本类型构造后只读，可并发调用；多服务器轮询在每次拨号内部进行（按顺序
// 尝试，UDP 失败再试 TCP），不跨调用累计状态。
type Resolver struct {
	resolver *net.Resolver
}

// NewResolver 基于 DNS 服务器列表构造强制解析器。
//
// servers 应为 host:port 形式（通常来自 NormalizeDNSServers）。切片会被复制并
// 去除空白项；入参为空或全为空白时回退内置 defaultDNSServers。forced 仅用于
// 兼容旧签名，始终按强制配置 DNS 处理。返回值总为非 nil。
func NewResolver(servers []string, forced bool) *Resolver {
	_ = forced
	filtered := make([]string, 0, len(servers))
	for _, server := range servers {
		server = strings.TrimSpace(server)
		if server == "" {
			continue
		}
		filtered = append(filtered, server)
	}
	if len(filtered) == 0 {
		filtered = append([]string(nil), defaultDNSServers...)
	}
	return &Resolver{resolver: newNetResolver(filtered)}
}

// newNetResolver 构造底层 net.Resolver，实现多服务器轮询与 UDP→TCP 回退。
//
// servers 已复制并过滤空白且保证非空。Dial 按顺序尝试各服务器：非 TCP 网络下
// 若 UDP 拨号失败则回退 TCP（兼容只放行 TCP:53 的网络），任一成功即返回。配置的
// DNS 服务器通常为 IP 字面量，拨号不会触发域名解析；返回的连接若为 *net.TCPConn
// 则不实现 net.PacketConn，Go 解析器会自动改用长度前缀的 stream 帧。
func newNetResolver(servers []string) *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			var errs []error
			for _, server := range servers {
				dialer := net.Dialer{Timeout: 5 * time.Second}
				conn, err := dialer.DialContext(ctx, network, server)
				if err == nil || network == "tcp" {
					return conn, err
				}
				errs = append(errs, err)
				// UDP 失败后回退 TCP，兼容只放行 TCP:53 的网络。
				conn, err = dialer.DialContext(ctx, "tcp", server)
				if err == nil {
					return conn, nil
				}
				errs = append(errs, err)
			}
			return nil, errors.Join(errs...)
		},
	}
}

// DialContext 始终使用配置 DNS 解析并拨号到 addr。
//
// timeout<=0 时使用 DefaultDialTimeout；nil 或未初始化 Resolver 返回错误。
// 网络/取消错误原样返回，调用方可配合 ctx.Err() 判断。不读取系统 DNS。
func (r *Resolver) DialContext(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error) {
	if r == nil || r.resolver == nil {
		return nil, errors.New("netx: resolver 未初始化")
	}
	if timeout <= 0 {
		timeout = DefaultDialTimeout
	}
	return dialWithResolver(ctx, network, addr, timeout, r.resolver)
}

// dialWithResolver 使用指定 net.Resolver 拨号。
func dialWithResolver(ctx context.Context, network, addr string, timeout time.Duration, resolver *net.Resolver) (net.Conn, error) {
	dialer := net.Dialer{Timeout: timeout, Resolver: resolver}
	return dialer.DialContext(ctx, network, addr)
}

// NormalizeDNSServers 规范化 DNS 服务器列表。
//
// 按逗号、分号、空格、换行、制表符切分，逐项去空白并跳过空项。每项规则：
//   - 能被 net.SplitHostPort 解析：保留 host:port；host 或 port 为空时用 53；
//   - 否则是 IP（兼容方括号）：补 53；
//   - 其余视为主机名：补 53。
//
// 返回顺序与输入一致，重复项保留；输入为空时返回空切片。
func NormalizeDNSServers(value string) []string {
	fields := strings.FieldsFunc(strings.TrimSpace(value), func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\t'
	})
	servers := make([]string, 0, len(fields))
	for _, field := range fields {
		server := strings.TrimSpace(field)
		if server == "" {
			continue
		}
		if host, port, err := net.SplitHostPort(server); err == nil {
			if host == "" || port == "" {
				server = net.JoinHostPort(strings.Trim(host, "[]"), "53")
			}
		} else if ip := net.ParseIP(strings.Trim(server, "[]")); ip != nil {
			server = net.JoinHostPort(ip.String(), "53")
		} else {
			server = net.JoinHostPort(server, "53")
		}
		servers = append(servers, server)
	}
	return servers
}

// IsDNSError 判断错误链中是否包含 *net.DNSError。nil 返回 false。
func IsDNSError(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr)
}
