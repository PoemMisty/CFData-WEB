// Package netx 提供无全局可变业务状态的网络原语：统一强制配置 DNS 的解析与
// 拨号、TCPing/HTTPing 探测、CF trace 解析、仅内嵌 CA 的 TLS 配置与管理面代理
// 拨号。
//
// 职责：
//   - NormalizeDNSServers/Resolver：规范化 DNS 服务器；解析与拨号全平台一律
//     强制使用配置 DNS（空/全空白回退内置默认 DNS），绝不读取或使用系统 DNS；
//   - Dialer：零值可用的可注入拨号器，可携带 Resolver；
//   - LookupHost/ResolveHost：按 Resolver 语义解析主机名，IP 字面量直返，
//     ResolveHost 按首次出现顺序去重并按上限截断；
//   - TCPing/HTTPing：分别测量 TCP 握手与 HTTP TTFB，支持 context 取消；
//   - FetchTrace：复用既有连接抓取 trace，返回 TTFB、状态码、完整 body 与解析结果；
//   - ParseTrace/TraceDataCenter：解析 CF trace 响应；
//   - TLSConfig：仅使用内嵌 CA（ca-certificates.crt）构造 TLS 配置，绝不读取系统
//     证书池；
//   - DefaultTransportWithRootCAs：克隆默认 transport 并注入统一根证书池，供包外
//     构造保持标准库默认行为的 HTTPS 客户端；
//   - ManagementHTTPClient：按传入代理字符串构造独立的管理面 HTTP 客户端
//     （克隆默认 transport、清零环境代理、注入 http/https/socks5 代理、失败脱敏
//     回退直连），仅供管理面出站使用；
//   - RedactURLUserinfo：剥离文本中 URL 的 userinfo，用于日志/错误脱敏；
//   - ParseProxyURL/ProxyFromEnv/MaskProxyURL：解析与发现管理面代理；
//   - NewSOCKS5Dialer/ApplyProxyToTransport：构造 SOCKS5 上下文拨号器并注入
//     HTTP transport（支持 http/https/socks5，socks5h 归一为 socks5）；代理主机
//     解析同样使用配置 DNS，不使用 proxy.Direct/系统 DNS。
//
// 依赖：仅标准库与 golang.org/x/net/proxy；HTTP 取数、业务拨号不在本包职责内。
// 管理面代理仅用于管理面请求，扫描/测速等业务拨号不应复用它。ManagementHTTPClient
// 只负责构造 client/transport，并在代理注入失败时通过调用方注入的 logf 记录脱敏
// 诊断，不直接写日志。
//
// 并发与状态：本包不持有可变业务状态，代理配置通过参数注入或函数返回值传递。
// Resolver/Dialer/代理拨号器构造后只读，可并发复用；TLSConfig 与
// ManagementHTTPClient 每次返回新配置/新连接池，不缓存共享的可变状态。根证书池
// 由 rootCAPool 构建一次后只读缓存（sync.Once），可安全并发共享；内嵌证书资产
// 不入库，由 scripts/fetch-ca.sh 在构建前下载。包级 seam parseEmbeddedRootCAs
// 仅允许串行测试替换、生产代码不修改，用于覆盖内嵌证书解析失败分支。
// 本包不直接打印日志、不退出进程，错误一律返回。
package netx
