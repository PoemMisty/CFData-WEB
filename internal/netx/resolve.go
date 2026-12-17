package netx

import (
	"context"
	"errors"
	"net"
	"strings"
)

// LookupHost 始终使用配置 DNS 解析指定主机名。
//
// host 去除首尾空白后为空返回错误。nil 或未初始化的 Resolver 返回错误；不做
// 系统 DNS 优先/回退。结果保持解析器返回顺序，不做去重/截断（去重与截断见
// ResolveHost）。并发安全。
func (r *Resolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	name := strings.TrimSpace(host)
	if name == "" {
		return nil, errors.New("netx: 主机名不能为空")
	}
	if r == nil || r.resolver == nil {
		return nil, errors.New("netx: resolver 未初始化")
	}
	return r.resolver.LookupHost(ctx, name)
}

// ResolveHost 强制使用配置 DNS 把 host 解析为至多 maxIPs 个 IP。
//
// host 去除首尾空白后为空返回错误；IP 字面量直接返回规范化后的自身。d 为 nil 或
// d.Resolver 为 nil 时使用内置默认强制解析器，绝不调用系统 DNS。结果按首次出现
// 顺序去重，maxIPs>0 时截断到前 maxIPs 个；maxIPs<=0 表示不限制。并发安全。
func ResolveHost(ctx context.Context, d *Dialer, host string, maxIPs int) ([]string, error) {
	name := strings.TrimSpace(host)
	if name == "" {
		return nil, errors.New("netx: 主机名不能为空")
	}
	if ip := net.ParseIP(name); ip != nil {
		return []string{ip.String()}, nil
	}

	resolver := (*Resolver)(nil)
	if d != nil {
		resolver = d.Resolver
	}
	if resolver == nil {
		resolver = NewResolver(nil, true)
	}
	addrs, err := resolver.LookupHost(ctx, name)
	if err != nil {
		return nil, err
	}
	addrs = dedupeStrings(addrs)
	if maxIPs > 0 && len(addrs) > maxIPs {
		addrs = addrs[:maxIPs]
	}
	return addrs, nil
}

// dedupeStrings 按首次出现顺序去除重复字符串。
func dedupeStrings(in []string) []string {
	if len(in) < 2 {
		return in
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
