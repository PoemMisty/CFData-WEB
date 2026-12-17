package netx

import (
	"crypto/tls"
)

// TLSConfig 构造用于指定服务器名的 TLS 配置。
//
// 行为：RootCAs 始终取统一的内嵌根证书池（见 rootCAPool），不读取系统 CA；即使
// 内嵌 CA 解析失败，rootCAPool 也返回非 nil 空池，使验证必然失败而非回退系统根
// 证书。每次调用返回新的 *tls.Config，不缓存、不修改共享状态；根证书池本身由
// rootCAPool 缓存并只读复用。
func TLSConfig(serverName string) *tls.Config {
	cfg := &tls.Config{ServerName: serverName}
	cfg.RootCAs = rootCAPool()
	return cfg
}
