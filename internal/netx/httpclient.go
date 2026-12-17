package netx

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"time"
)

// ManagementHTTPClient 构造一次管理面出站请求所需的 HTTP 客户端。
//
// 用途：管理面（远端上传、官方/精简 IP 段与位置数据下载等）每次发起操作时，
// 按调用方传入的代理字符串新建一个 *http.Client，使运行期代理变更在下一次操作
// 即时生效。扫描/测速等业务拨号不应调用本函数；NSB 网络输入源属业务输入，调用方
// 应传入空代理（直连），不得注入管理面代理。
//
// 行为：
//   - 以 http.DefaultTransport 的克隆为基底，显式把 base.Proxy 置为 nil，
//     避免清除运行期代理后仍按 HTTP_PROXY/HTTPS_PROXY 等环境变量走代理；
//   - 注入内嵌根证书池（系统 CA 不参与验证），不设置 ServerName，交给 Go 按 host 填；
//   - 拨号始终使用配置 DNS 解析器（resolvers 首个非 nil 项；缺省时使用内置默认
//     强制 DNS），绝不使用系统 DNS；
//   - proxy 为空时按直连返回；proxy 非空时经 ParseProxyURL 规范化后再注入：
//     解析失败或注入失败都只记录脱敏日志并回退干净直连，绝不 panic；
//   - 返回值总是非 nil 的 &http.Client{Transport: base, Timeout: timeout}。
//
// 并发：本函数不缓存任何 client/transport，可在多个 goroutine 中安全并发调用，
// 每次得到独立的连接池。调用方在使用完毕后应调用 CloseIdleConnections 释放空闲
// 连接，避免短生命周期 client 泄漏连接。
//
// 安全：日志只写 ParseProxyURL/ApplyProxyToTransport 已脱敏的错误文本或固定文案，
// 绝不打印原始代理 URL 或 userinfo。注入失败时重新克隆 transport 并清零 Proxy，
// 确保回退路径确实是直连而非误用环境代理。
func ManagementHTTPClient(proxy string, timeout time.Duration, logf func(string, ...any), resolvers ...*Resolver) *http.Client {
	resolver := effectiveResolver(resolvers...)
	base := newManagementBaseTransport(resolver)
	// 显式清零环境代理：默认 transport 的 Proxy 指向 ProxyFromEnvironment，
	// 不清零会导致“运行期代理已清除”后仍被环境变量接管。
	base.Proxy = nil

	u, err := ParseProxyURL(proxy)
	if err != nil {
		// ParseProxyURL 的错误文本已脱敏，不含原始 URL/userinfo，可安全记录。
		if logf != nil {
			logf("管理面代理解析失败，回退直连: %s", err.Error())
		}
	} else if u != nil {
		if err := ApplyProxyToTransport(base, u, resolver); err != nil {
			// 注入失败（如 socks5 拨号器构造失败）时错误可能含主机信息，
			// 仍不含口令；这里记录后重置 transport 为干净直连。
			if logf != nil {
				logf("管理面代理注入失败，回退直连: %s", err.Error())
			}
			base.CloseIdleConnections()
			base = newManagementBaseTransport(resolver)
			base.Proxy = nil
		}
	}

	return &http.Client{Transport: base, Timeout: timeout}
}

// effectiveResolver 返回首个非 nil 的配置解析器；缺省时构造内置默认强制解析器。
//
// 绝不返回 nil，确保任何调用路径都不会退化为系统 DNS。
func effectiveResolver(resolvers ...*Resolver) *Resolver {
	if len(resolvers) > 0 && resolvers[0] != nil && resolvers[0].resolver != nil {
		return resolvers[0]
	}
	return NewResolver(nil, true)
}

// transportDialContext 返回基于指定配置 DNS 解析器的 transport 拨号函数。
//
// 使用 DefaultDialTimeout 作为单次拨号兜底超时，并继承传入 ctx 的取消/超时；
// 目标主机名一律经 resolver 解析，不使用系统 DNS。
func transportDialContext(resolver *Resolver) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialer := net.Dialer{
			Timeout:  DefaultDialTimeout,
			Resolver: resolver.resolver,
		}
		return dialer.DialContext(ctx, network, addr)
	}
}

// newManagementBaseTransport 构造管理面 client 的基底 transport。
//
// 以 cloneDefaultTransport 克隆默认 transport 继承其默认参数（连接池、HTTP/2、
// 超时等），再通过 applyRootCAs 注入内嵌根证书池并注入强制配置 DNS 的 DialContext。
// 返回值仅供本函数内修改，不共享。
func newManagementBaseTransport(resolver *Resolver) *http.Transport {
	base := cloneDefaultTransport()
	applyRootCAs(base)
	base.DialContext = transportDialContext(resolver)
	return base
}

// DefaultTransportWithRootCAs 返回克隆默认 transport 并注入内嵌根证书池的 transport。
//
// 用途：供包外（如 remote/scan 等）构造“保持标准库默认行为 + 使用统一内嵌根证书池
// + 强制配置 DNS”的 HTTP client，避免直接使用 http.DefaultTransport 而丢失内嵌 CA
// 或不使用系统 DNS。
// 行为：
//   - 克隆 http.DefaultTransport，保留其环境代理（ProxyFromEnvironment）、连接池、
//     HTTP/2 等默认语义；
//   - 复制并补全 TLSClientConfig.RootCAs（始终内嵌 CA），不设置 ServerName，交由
//     Go 按目标 host 自动填充；
//   - DialContext 使用 resolvers 首个非 nil 解析器（缺省内置默认强制 DNS），所有
//     直接连接与代理主机解析均不走系统 DNS；
//   - 若默认 transport 被替换为非 *http.Transport，则按标准库默认参数显式构造。
//
// 并发：每次返回独立 transport，可安全并发使用；调用方用完后应调用
// CloseIdleConnections 释放空闲连接。
func DefaultTransportWithRootCAs(resolvers ...*Resolver) *http.Transport {
	resolver := effectiveResolver(resolvers...)
	base := cloneDefaultTransport()
	applyRootCAs(base)
	base.DialContext = transportDialContext(resolver)
	return base
}

// cloneDefaultTransport 克隆默认 transport，或在非常规替换时显式构造等价 transport。
//
// 优先克隆 http.DefaultTransport 以继承其默认参数；若该全局值被外部替换为非
// *http.Transport（少见但可能），则按标准库默认参数显式构造（含 30s 拨号超时与
// TCP keepalive），避免类型断言 panic。返回值仅供本函数内修改，不共享。
func cloneDefaultTransport() *http.Transport {
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		return base.Clone()
	}
	return &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
}

// applyRootCAs 把统一的内嵌根证书池注入 transport 的 TLSClientConfig。
//
// 若已有 TLSClientConfig 先克隆再改，避免修改共享配置；未设置时新建。
// RootCAs 取 rootCAPool()（始终内嵌 CA，且永不为 nil：解析失败时为空池，验证必然
// 失败而不会回退系统根证书）。不设置 ServerName，让 TLS 握手按目标 host 自动填充。
func applyRootCAs(transport *http.Transport) {
	pool := rootCAPool()
	if transport.TLSClientConfig != nil {
		transport.TLSClientConfig = transport.TLSClientConfig.Clone()
		transport.TLSClientConfig.RootCAs = pool
		return
	}
	transport.TLSClientConfig = &tls.Config{RootCAs: pool}
}
