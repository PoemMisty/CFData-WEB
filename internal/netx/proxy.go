package netx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"

	"golang.org/x/net/proxy"
)

// ContextDialer 是可取消的拨号抽象，便于把代理解析结果注入 HTTP transport。
//
// DialContext 需在 ctx 取消/超时时尽快返回，并返回可用 errors.Is 判定的错误
// （通常是 ctx.Err()）。实现应并发安全且不修改自身状态。
type ContextDialer interface {
	// DialContext 经代理建立到 addr 的连接；network 通常为 "tcp"。
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

// proxyEnvKeys 返回管理面代理环境变量的扫描顺序（含大小写两种写法）。
//
// 每次调用返回新的局部切片，避免包级可变状态：调用方即使修改返回值也不会
// 影响后续扫描，符合本包“无全局可变状态”的约束。
func proxyEnvKeys() []string {
	return []string{
		"HTTPS_PROXY", "https_proxy",
		"HTTP_PROXY", "http_proxy",
		"ALL_PROXY", "all_proxy",
	}
}

// ParseProxyURL 解析管理面代理地址，返回规范化后的副本。
//
// 规则：
//   - 去除首尾空白后为空时返回 (nil, nil)，表示“未配置代理”；
//   - 缺少 "://" 返回错误，提示支持 socks5://、socks5h://、http://、https://；
//   - url.Parse 失败统一返回固定脱敏错误，不回显任何底层错误文本；缺少主机
//     或缺少端口返回明确但不含原始地址的错误；
//   - scheme 统一小写，仅接受 http/https/socks5/socks5h，socks5h 归一为 socks5；
//     其它 scheme 返回错误（只含 scheme 名称）。
//
// 返回值是入参解析结果的副本，调用方修改不会影响内部状态。本函数不读取环境、
// 不设置全局、不打印。解析失败时错误信息不回显原始 URL、userinfo 或端口/转义
// 片段，避免泄露代理口令：url.Parse 的错误可能包含“invalid port ":secret" after
// host”等原文本，因此这里**一律**丢弃底层错误，只返回固定文案。
func ParseProxyURL(raw string) (*url.URL, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return nil, nil
	}
	if !strings.Contains(value, "://") {
		return nil, errors.New("代理地址缺少协议头，请使用 socks5://、socks5h://、http:// 或 https:// 开头")
	}
	parsed, err := url.Parse(value)
	if err != nil {
		// 不包装底层错误：url.Parse 的错误可能把口令片段当作非法端口/转义
		// 回显，统一固定文案可确保任何输入都不泄露敏感内容。
		return nil, errors.New("代理地址解析失败（详情已脱敏）")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if parsed.Hostname() == "" {
		return nil, errors.New("代理地址缺少主机")
	}
	if parsed.Port() == "" {
		return nil, errors.New("代理地址缺少端口")
	}
	switch scheme {
	case "http", "https":
	case "socks5", "socks5h":
		scheme = "socks5"
	default:
		return nil, fmt.Errorf("不支持的代理协议 %s://（支持 socks5://、socks5h://、http://、https://）", parsed.Scheme)
	}
	u := *parsed
	u.Scheme = scheme
	return &u, nil
}

// ProxyFromEnv 按固定优先级扫描代理环境变量并返回首个合法代理。
//
// 扫描顺序为 HTTPS_PROXY、https_proxy、HTTP_PROXY、http_proxy、ALL_PROXY、
// all_proxy。值为空或 url.Parse 失败的项跳过；scheme 仅接受 socks5/socks5h/
// http/https，socks5h 归一为 socks5。返回值是解析结果的副本；全部不合法时
// 返回 nil。本函数只读环境，不设置或清理变量，不打印。
func ProxyFromEnv() *url.URL {
	for _, key := range proxyEnvKeys() {
		value := strings.TrimSpace(os.Getenv(key))
		if value == "" {
			continue
		}
		parsed, err := url.Parse(value)
		if err != nil {
			continue
		}
		scheme := strings.ToLower(parsed.Scheme)
		switch scheme {
		case "socks5", "socks5h":
			scheme = "socks5"
		case "http", "https":
		default:
			continue
		}
		u := *parsed
		u.Scheme = scheme
		return &u
	}
	return nil
}

// MaskProxyURL 返回用于展示的代理地址，隐藏 userinfo 与 path。
//
// u 为 nil 时返回空字符串；否则返回 "scheme://host"（host 含端口）。本函数
// 不修改 u。
func MaskProxyURL(u *url.URL) string {
	if u == nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// socks5ContextDialer 把 x/net/proxy 的 Dialer 适配为 ContextDialer。
//
// 当底层实现自身支持 DialContext 时直接委托；否则用 goroutine 包装阻塞式
// Dial。后者无法真正中止底层拨号：ctx 取消时立即返回 ctx.Err()，底层拨号
// 完成后的连接会被关闭并丢弃。
//
// 注意：若底层 Dial 永不返回，为接收其迟到结果而启动的清理 goroutine 也会
// 永远阻塞、无法回收；本类型不承诺消除这一 goroutine 泄漏，只能在底层最终
// 返回时关闭其连接。
type socks5ContextDialer struct {
	dialer proxy.Dialer
}

// DialContext 经底层 SOCKS5 拨号器连接 addr。
//
// ctx 取消/超时返回对应错误；底层支持上下文时取消会传递到底层拨号，否则
// 按上述 goroutine 语义尽快返回并清理迟到的连接。结果与取消同时就绪时取消
// 优先：即便先收到结果，也会再次检查 ctx.Err()，关闭该连接后返回取消错误。
func (d *socks5ContextDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if cd, ok := d.dialer.(ContextDialer); ok {
		return cd.DialContext(ctx, network, addr)
	}
	type result struct {
		conn net.Conn
		err  error
	}
	// 带缓冲通道：底层 Dial 无法取消时会阻塞至完成，缓冲确保其发送不会阻塞。
	ch := make(chan result, 1)
	go func() {
		conn, err := d.dialer.Dial(network, addr)
		ch <- result{conn: conn, err: err}
	}()
	select {
	case <-ctx.Done():
		// ctx 已取消：外层不再等待结果，启动清理 goroutine 接收迟到的连接并
		// 关闭；底层拨号本身无法中止（若其永不返回，该 goroutine 也无法回收）。
		go func() {
			r := <-ch
			if r.conn != nil {
				_ = r.conn.Close()
			}
		}()
		return nil, ctx.Err()
	case r := <-ch:
		// 结果与取消可能同时就绪，select 会随机选择其中一支；此处再检查一次
		// ctx.Err()，确保取消优先：关闭已建立的连接并返回取消错误。
		if err := ctx.Err(); err != nil {
			if r.conn != nil {
				_ = r.conn.Close()
			}
			return nil, err
		}
		return r.conn, r.err
	}
}

// resolverForwardDialer 把配置 DNS 解析器适配为 x/net/proxy.Dialer 与
// ContextDialer，用于拨号 SOCKS5 代理主机。
//
// 行为：Dial/DialContext 均经 net.Dialer{Resolver: resolver} 建立连接，绝不使用
// 系统 DNS。resolver 在构造时固定且只读，可并发调用。
type resolverForwardDialer struct {
	// resolver 是强制使用的配置 DNS 解析器，已保证非 nil。
	resolver *net.Resolver
}

// Dial 使用配置 DNS 建立到 addr 的连接（无上下文版本）。
func (d *resolverForwardDialer) Dial(network, addr string) (net.Conn, error) {
	dialer := net.Dialer{Resolver: d.resolver}
	return dialer.Dial(network, addr)
}

// DialContext 使用配置 DNS 建立到 addr 的连接，支持 ctx 取消/超时。
func (d *resolverForwardDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := net.Dialer{Resolver: d.resolver}
	return dialer.DialContext(ctx, network, addr)
}

// NewSOCKS5Dialer 构造经 SOCKS5 代理拨号的 ContextDialer。
//
// u 为 nil 时返回错误；scheme 接受 socks5 与 socks5h（socks5h 表示由代理侧
// 解析域名，本类型内部统一按 socks5 处理），其它 scheme 返回错误；主机名为空
// 或端口为空同样返回明确错误。即便调用方直接构造 *url.URL 绕过 ParseProxyURL，
// 本函数仍会执行全部上述校验，不会把非法地址交给底层拨号器。u.User 存在时取
// 其用户名/密码作为认证信息，否则不做认证。底层使用 golang.org/x/net/proxy 的
// SOCKS5 拨号器；前置拨号（连接代理主机）不得使用 proxy.Direct（会回退系统
// DNS），而是使用 resolvers 中首个非 nil 的配置解析器，缺省时使用内置默认
// 强制 DNS。返回对象只读，可并发调用。本函数不打印、不退出。
func NewSOCKS5Dialer(u *url.URL, resolvers ...*Resolver) (ContextDialer, error) {
	if u == nil {
		return nil, errors.New("netx: socks5 代理 URL 不能为空")
	}
	switch strings.ToLower(u.Scheme) {
	case "socks5", "socks5h":
	default:
		return nil, fmt.Errorf("netx: 非 socks5/socks5h 代理协议: %s", u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, errors.New("netx: socks5 代理地址缺少主机")
	}
	if u.Port() == "" {
		return nil, errors.New("netx: socks5 代理地址缺少端口")
	}
	var auth *proxy.Auth
	if u.User != nil {
		password, _ := u.User.Password()
		auth = &proxy.Auth{User: u.User.Username(), Password: password}
	}
	resolver := effectiveResolver(resolvers...)
	forward := &resolverForwardDialer{resolver: resolver.resolver}
	dialer, err := proxy.SOCKS5("tcp", u.Host, auth, forward)
	if err != nil {
		// 当前 golang.org/x/net/proxy.SOCKS5 实现恒返回 nil 错误，此分支仅为
		// 防御未来版本行为变化而保留，正常路径不可达。
		return nil, fmt.Errorf("netx: 构造 socks5 拨号器失败: %w", err)
	}
	return &socks5ContextDialer{dialer: dialer}, nil
}

// ApplyProxyToTransport 把管理面代理注入 HTTP transport。
//
// 行为：
//   - t 为 nil 返回错误；
//   - u 为 nil 不改动 transport，返回 nil；
//   - scheme 为 socks5/socks5h（内部统一按 socks5 处理）：先构造 SOCKS5 拨号器
//     （失败则返回且不改动 transport），再设置 t.Proxy=nil、t.DialContext 为
//     SOCKS5 拨号；代理主机名经 resolvers 首个非 nil 解析器解析（缺省内置默认
//     强制 DNS），绝不使用系统 DNS 或 proxy.Direct；
//   - scheme 为 http/https：仅设置 t.Proxy=http.ProxyURL(u)，不修改
//     t.DialContext，也不会清理此前注入的 SOCKS5 DialContext；
//   - 其它 scheme 返回错误且不改动 transport。
//
// 注入约定：同一 transport 只应注入一次代理。若此前已注入过 SOCKS5，再改用
// http/https 时旧的 DialContext 仍会生效，可能造成网络路径与预期不符——此
// 场景应新建 transport 后重新注入。http/https 分支不会清空调用方自定义的
// 直连 DialContext，以免误删调用方的拨号逻辑。
//
// 该代理仅用于管理面（如版本检查、Web 上游请求）；扫描/测速等业务拨号不应
// 复用管理面代理。本函数不打印、不退出。
func ApplyProxyToTransport(t *http.Transport, u *url.URL, resolvers ...*Resolver) error {
	if t == nil {
		return errors.New("netx: transport 不能为空")
	}
	if u == nil {
		return nil
	}
	switch strings.ToLower(u.Scheme) {
	case "socks5", "socks5h":
		dialer, err := NewSOCKS5Dialer(u, resolvers...)
		if err != nil {
			// u 可能缺少主机/端口（直接构造 URL 绕过 ParseProxyURL），此时
			// NewSOCKS5Dialer 返回明确错误；失败时不改动 transport。
			return err
		}
		t.Proxy = nil
		t.DialContext = dialer.DialContext
		return nil
	case "http", "https":
		t.Proxy = http.ProxyURL(u)
		return nil
	default:
		return fmt.Errorf("netx: 不支持的代理协议: %s", u.Scheme)
	}
}
