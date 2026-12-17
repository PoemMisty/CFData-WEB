package ws

import (
	"net/http"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/netx"
)

// proxyResolver 是管理面代理的只读来源，仅暴露读取当前运行期代理值。
//
// *proxycfg.Manager 天然满足该接口；测试可用轻量假实现覆盖非法值分支，
// 避免直接改写 Manager 内部状态。实现必须并发安全，Get 返回空串表示无代理。
type proxyResolver interface {
	// Get 返回当前代理的完整 URL；空字符串表示无代理。
	Get() string
}

// managementHTTPClient 构造一次管理面出站 HTTP 请求所需的客户端。
//
// 本函数是 netx.ManagementHTTPClient 的薄包装：先安全读取 mgr 的当前值（mgr 为
// nil 或 typed-nil 的 *proxycfg.Manager 时 Get 返回空串），再委托 netx 层完成
// transport 克隆、环境代理清零、代理注入与脱敏回退。真正的安全逻辑统一在 netx
// 中维护，避免接入层重复实现。
//
// 并发：Get 并发安全；每次调用返回独立连接池，调用方使用完毕后应调用
// CloseIdleConnections 释放空闲连接。扫描/测速/复验等业务拨号不应调用本函数。
func managementHTTPClient(mgr proxyResolver, timeout time.Duration, logf func(string, ...any), resolvers ...*netx.Resolver) *http.Client {
	proxy := ""
	if mgr != nil {
		proxy = mgr.Get()
	}
	return netx.ManagementHTTPClient(proxy, timeout, logf, resolvers...)
}
