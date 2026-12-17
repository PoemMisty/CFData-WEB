package netx

import (
	"crypto/x509"
	_ "embed"
	"sync"
)

// embeddedCA 是构建期内嵌的根证书包（PEM 格式）。
//
// 该文件不随源码入库：由 scripts/fetch-ca.sh 在构建/测试前从
// https://curl.se/ca/cacert.pem 下载。file 缺失时 go:embed 会让编译直接失败，
// 这是预期行为——所有 CI 与本地构建都必须先下载证书，避免发布缺失 CA 的产物。
//
// 全平台 TLS 根证书一律只使用本内嵌证书池，不读取 x509.SystemCertPool。
//
//go:embed ca-certificates.crt
var embeddedCA []byte

// parseEmbeddedRootCAs 解析内嵌 PEM 并返回独立证书池。
//
// 返回 nil 表示内嵌证书不可用（文件为空或 PEM 解析失败）。该变量是 seam：生产
// 恒为下方实现，**生产代码不得修改**；仅测试可串行替换以注入解析失败分支，
// 替换后需 resetRootCAPoolCache。生产实现只读 embeddedCA，不修改其内容。
//
// 注意：本函数返回 nil 只代表“无法构造出含证书的池”，调用方 rootCAPool 会把 nil
// 归一为非 nil 的空池，确保下游 tls.Config.RootCAs 永不为 nil（失败即关闭）。
var parseEmbeddedRootCAs = func() *x509.CertPool {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(embeddedCA) {
		// 没有任何可解析证书时返回 nil，交由 rootCAPool 归一为空池。
		return nil
	}
	return pool
}

// rootCAPoolCache 缓存 rootCAPool 的解析结果，避免测速等高频调用反复解析证书。
//
// 缓存一旦初始化后只读：初始化由 sync.Once 保证恰好执行一次，之后所有 goroutine
// 只读取 rootCAPoolCached，因此并发安全。测试可通过 resetRootCAPoolCache 清空后
// 重新初始化。
var (
	// rootCAPoolOnce 保证构建根证书池的逻辑只执行一次。
	rootCAPoolOnce sync.Once
	// rootCAPoolCached 是首次构建后共享的只读证书池（始终非 nil；解析失败时为空池）。
	rootCAPoolCached *x509.CertPool
)

// rootCAPool 返回统一的内嵌根证书池。
//
// 行为：始终解析内嵌证书包（embeddedCA），不读取系统证书池，也不做“系统优先/
// 失败回退”。若解析失败或解析结果为空（parseEmbeddedRootCAs 返回 nil），本函数返回
// **非 nil 的空 x509.CertPool**，从而让 tls.Config.RootCAs 非 nil：Go 不会在
// RootCAs 为 nil 时静默改用系统根证书，因此验证会因缺少根证书而必然失败（失败
// 即关闭），确保“只用内嵌 CA”的不变量。
//
// 并发：返回值首次计算后缓存并只读，可被多个 goroutine 安全共享；调用方不应修改
// 返回的 *x509.CertPool。缓存语义由 sync.Once 与包级只读变量保证。
func rootCAPool() *x509.CertPool {
	rootCAPoolOnce.Do(func() {
		rootCAPoolCached = parseEmbeddedRootCAs()
		if rootCAPoolCached == nil {
			// 归一为非 nil 空池，避免 RootCAs=nil 触发 Go 回退系统根证书。
			rootCAPoolCached = x509.NewCertPool()
		}
	})
	return rootCAPoolCached
}

// resetRootCAPoolCache 清空根证书池缓存，仅供单元测试制造可控的初始化顺序。
//
// 非并发安全：调用方必须确保没有其他 goroutine 正在使用或初始化缓存（测试中为
// 串行执行）；生产代码不得调用。
func resetRootCAPoolCache() {
	rootCAPoolOnce = sync.Once{}
	rootCAPoolCached = nil
}
