package ws

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/geo"
	"github.com/PoemMisty/CFData-WEB/internal/netx"
	"github.com/PoemMisty/CFData-WEB/internal/proxycfg"
	"github.com/PoemMisty/CFData-WEB/internal/runtimepath"
	"github.com/PoemMisty/CFData-WEB/internal/scan"
)

// 官方扫描相关的本地资产路径与下载地址。
//
// IP 段优先读取运行基准目录下的本地文件，缺失时再从 ip.609909.xyz 下载并原子写回；
// 位置数据优先使用入库的 assets/locations.json，缺失时下载缓存到运行基准目录。所有
// 相对路径均相对运行基准目录（非 Android 为可执行文件目录，Android 为 filesDir），
// 显式绝对路径保持不变，便于部署时直接放置文件。
const (
	// officialIPsV4File 是官方 IPv4 段本地缓存文件名。
	officialIPsV4File = "ips-v4.txt"
	// officialIPsV6File 是官方 IPv6 段本地缓存文件名。
	officialIPsV6File = "ips-v6.txt"
	// officialIPsV4URL 是官方 IPv4 段缺失时的下载地址。
	officialIPsV4URL = "https://ip.609909.xyz/ips-v4.txt"
	// officialIPsV6URL 是官方 IPv6 段缺失时的下载地址。
	officialIPsV6URL = "https://ip.609909.xyz/ips-v6.txt"
	// locationsAssetPath 是入库的默认位置数据路径。
	locationsAssetPath = "assets/locations.json"
	// locationsCachePath 是位置数据缺失时下载缓存到运行基准目录的文件名。
	locationsCachePath = "locations.json"
)

// locationsDownloadTimeout 是下载位置数据时 HTTP 客户端的整体超时。
//
// 与请求上下文配合：ctx 取消会立即中止请求，客户端超时则兜底约束最长耗时。
const locationsDownloadTimeout = 10 * time.Second

// officialIPDownloadTimeout 是官方 IP 段缺失时下载客户端的整体超时。
//
// legacy 用无超时的默认客户端；v2 改为固定超时，避免异常上游长期占用任务。
const officialIPDownloadTimeout = 10 * time.Second

// locationsMaxBytes 是位置数据响应体的最大读取字节数（4 MiB）。
//
// 位置表正常只有数十 KiB；设置上限防止异常服务端返回超大响应导致内存占用失控。
// 读取时多读 1 字节用于判断是否超限，超限直接返回错误由调用方降级。
const locationsMaxBytes = 4 << 20

// ASN 数据库下载相关常量。
const (
	// asnDownloadTimeout 是 ASN 数据库下载客户端的整体超时。
	//
	// GeoLite2-ASN.mmdb 约十余 MiB，慢网下耗时较长；固定 60s 兜底，同时任务 ctx
	// 取消仍会立即中止下载。
	asnDownloadTimeout = 60 * time.Second
	// asnMaxBytes 是 ASN 数据库响应体的最大读取字节数（64 MiB）。
	//
	// 读取时多读 1 字节判断是否超限，超限直接报错由调用方降级，避免异常服务端
	// 返回超大响应导致内存占用失控。
	asnMaxBytes = 64 << 20
)

// resolverForConfig 按配置构造强制使用配置 DNS 的解析器。
//
// 空/全空白 DNS 回退内置默认 DNS（223.5.5.5,8.8.8.8），始终返回非 nil；绝不
// 读取系统 DNS，DNSForced 仅为兼容字段不影响行为。
func resolverForConfig(cfg config.File) *netx.Resolver {
	return netx.NewResolver(netx.NormalizeDNSServers(cfg.Network.DNS), cfg.Network.DNSForced)
}

// resolverFromStore 从配置存储读取当前配置并构造强制 DNS 解析器。
//
// store 为 nil 时使用内置默认强制 DNS，确保任何调用路径都不会退化为系统 DNS。
func resolverFromStore(store *config.Store) *netx.Resolver {
	if store == nil {
		return netx.NewResolver(nil, true)
	}
	return resolverForConfig(store.Get())
}

// dialerFor 根据当前配置构造统一拨号器。
//
// DNS 列表经 netx.NormalizeDNSServers 规范化后传给 netx.NewResolver，空列表自动
// 回退内置默认强制 DNS；全程不使用系统 DNS。
func dialerFor(cfg config.File) *netx.Dialer {
	return netx.NewDialer(0, resolverForConfig(cfg))
}

// officialSource 返回官方扫描的 IP 段来源（不注入管理面代理）。
//
// 保留无 client 的形态供测试与不需要代理的调用方使用；处理器应改用
// officialSourceWithClient 注入按运行期代理构造的客户端。
func officialSource(ipType int) scan.Source {
	return officialSourceWithClient(ipType, nil)
}

// officialSourceWithClient 返回官方扫描的 IP 段来源并注入给定 HTTP 客户端。
//
// ipType 为 6 时使用 IPv6 文件/URL，其余（含非法值）使用 IPv4；非法 ipType 由
// config.Validate 与 scan.RunOfficial 兜底。来源启用 Cache，下载成功后原子写回
// 运行基准目录，下次优先读取本地文件。client 为 nil 时 scan.FileOrURLSource 回退到
// 注入统一根证书池的客户端（netx.DefaultTransportWithRootCAs）；处理器应传入
// managementHTTPClient 以让运行期代理生效。
func officialSourceWithClient(ipType int, client *http.Client) scan.Source {
	if ipType == 6 {
		return scan.FileOrURLSource{
			LocalPath: officialIPsV6File,
			URL:       officialIPsV6URL,
			Client:    client,
			Cache:     true,
		}
	}
	return scan.FileOrURLSource{
		LocalPath: officialIPsV4File,
		URL:       officialIPsV4URL,
		Client:    client,
		Cache:     true,
	}
}

// sourceWithClient 包装一次性 IP 段来源，并在每次 Load 后释放管理面 client。
//
// scan.Source 接口没有关闭钩子，而 managementHTTPClient 每次构造独立连接池；
// 若不释放，下载产生的空闲连接会滞留到 GC。本包装在 Load 返回后（无论读取
// 本地文件、成功下载还是失败）都调用 client.CloseIdleConnections；没有空闲
// 连接时该调用为安全 no-op。来源本身视为一次性使用，不承诺跨 Load 复用连接。
type sourceWithClient struct {
	// inner 是真正执行读取的来源（通常为 scan.FileOrURLSource）；零值不可用，
	// 生产路径恒由处理器注入非 nil 实现。
	inner scan.Source
	// client 是本次来源使用的管理面 HTTP 客户端；可为 nil。
	client *http.Client
}

// Load 调用 inner.Load 并在返回前关闭 client 的空闲连接。
//
// 返回值与错误原样透传，不改变 inner 的语义；关闭连接失败无返回值可上报，
// 因此忽略。ctx 直接透传给 inner。
func (s sourceWithClient) Load(ctx context.Context) ([]byte, error) {
	data, err := s.inner.Load(ctx)
	// 即使读取本地文件/失败也要调用：无空闲连接时是安全 no-op。
	if s.client != nil {
		s.client.CloseIdleConnections()
	}
	return data, err
}

// loadLocations 解析数据中心位置数据，按“入库资产优先、缺失再下载”的顺序降级。
//
// 行为：
//   - assets/locations.json 可读：直接解析返回；
//   - 文件不存在：用带超时的 HTTP 客户端下载并缓存到运行基准目录 locations.json；
//   - 其它读取/解析/下载失败：仅经 logf 脱敏记录，返回 nil，扫描继续但 DC 位置
//     字段留空。
//
// ctx 贯穿下载与解析入口，任务取消时可中止下载；返回的 *geo.Locations 满足
// scan.LocationLookup，nil 时 RunOfficial 会跳过位置回填。
func loadLocations(ctx context.Context, logf func(string, ...any), resolvers ...*netx.Resolver) scan.LocationLookup {
	fetch := func(ctx context.Context, url string) ([]byte, error) {
		return defaultLocationsFetch(ctx, url, resolvers...)
	}
	return loadLocationsWith(ctx, logf, fetch)
}

// loadLocationsWithManager 用当前运行期代理构造管理面 client 来下载位置数据。
//
// 它通过 loadLocationsWith 的 fetch seam 注入一个闭包：每次下载都按 mgr 当前值
// 重新构造 managementHTTPClient（固定 locationsDownloadTimeout），因此 proxy/set
// 的变更会在下一次下载时即时生效。mgr 为 nil 时按直连处理；任何失败仍由
// loadLocationsWith 降级并写脱敏日志。返回值语义与 loadLocations 一致。
func loadLocationsWithManager(ctx context.Context, mgr *proxycfg.Manager, logf func(string, ...any), resolvers ...*netx.Resolver) scan.LocationLookup {
	fetch := func(ctx context.Context, url string) ([]byte, error) {
		client := managementHTTPClient(mgr, locationsDownloadTimeout, logf, resolvers...)
		defer client.CloseIdleConnections()
		return fetchLocations(ctx, client, url)
	}
	return loadLocationsWith(ctx, logf, fetch)
}

// loadLocationsWith 是 loadLocations 的可注入实现，便于用假 fetch 做确定性测试。
//
// fetch 为 nil 时 geo.LoadOrDownloadLocations 会返回错误，这里按降级处理。任何
// 错误都只写脱敏日志并返回 nil。
func loadLocationsWith(ctx context.Context, logf func(string, ...any), fetch func(context.Context, string) ([]byte, error)) scan.LocationLookup {
	loc, err := geo.LoadLocationsFile(runtimepath.Resolve(locationsAssetPath))
	if err == nil {
		return loc
	}
	if !errors.Is(err, os.ErrNotExist) {
		logLocationsFailure(logf, "读取", err)
		return nil
	}
	loc, err = geo.LoadOrDownloadLocations(ctx, runtimepath.Resolve(locationsCachePath), fetch)
	if err != nil {
		logLocationsFailure(logf, "加载", err)
		return nil
	}
	return loc
}

// logLocationsFailure 记录位置数据加载失败，错误文本先脱敏再写日志。
func logLocationsFailure(logf func(string, ...any), stage string, err error) {
	if logf == nil {
		return
	}
	logf("WS 官方扫描 %s位置数据失败: %s", stage, sanitizeLogField(err.Error()))
}

// defaultLocationsFetch 用带超时的 HTTP 客户端下载位置数据。
//
// 客户端只注入内嵌根证书池（系统 CA 不参与）并使用配置 DNS（resolvers 首个非 nil
// 项，缺省内置默认强制 DNS），避免默认系统证书/解析器缺失时 HTTPS 下载失败。
func defaultLocationsFetch(ctx context.Context, url string, resolvers ...*netx.Resolver) ([]byte, error) {
	client := &http.Client{
		Transport: netx.DefaultTransportWithRootCAs(resolvers...),
		Timeout:   locationsDownloadTimeout,
	}
	// 新建的 transport 在下载结束后关闭空闲连接，避免滞留到 IdleConnTimeout。
	defer client.CloseIdleConnections()
	return fetchLocations(ctx, client, url)
}

// fetchLocations 发起 GET 并返回响应体，要求 2xx 状态码且不超过大小上限。
//
// client 必须非 nil；ctx 为 nil 时由 http.NewRequestWithContext 报错。读取使用
// io.LimitReader 限制为 locationsMaxBytes+1 字节，超出上限直接报错，避免异常
// 服务端把超大响应读入内存。错误均包装为面向日志的说明，调用方负责脱敏与降级。
func fetchLocations(ctx context.Context, client *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("构造位置数据下载请求失败: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("下载位置数据失败: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("下载位置数据失败: 非 2xx 状态码 %d", resp.StatusCode)
	}
	// 多读 1 字节以区分“恰好等于上限”与“超过上限”。
	data, err := io.ReadAll(io.LimitReader(resp.Body, locationsMaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("读取位置数据响应失败: %w", err)
	}
	if len(data) > locationsMaxBytes {
		return nil, fmt.Errorf("下载位置数据失败: 响应体超过 %d 字节上限", locationsMaxBytes)
	}
	return data, nil
}

// fetchASNData 发起 GET 下载 ASN 数据库，要求 2xx 状态码且不超过 asnMaxBytes。
//
// client 必须非 nil；ctx 为 nil 时由 http.NewRequestWithContext 报错。读取多读 1
// 字节以区分“恰好等于上限”与“超过上限”。错误文本可能回显含 userinfo 的 URL 或
// 代理地址，返回前统一经 redactNSBUserinfo 脱敏，调用方仍可再对汇总日志脱敏。
func fetchASNData(ctx context.Context, client *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("构造 ASN 下载请求失败: %s", redactNSBUserinfo(err.Error()))
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("下载 ASN 数据库失败 %s: %s", redactNSBUserinfo(url), redactNSBUserinfo(err.Error()))
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("下载 ASN 数据库失败: 非 2xx 状态码 %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, asnMaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("读取 ASN 数据库响应失败: %s", redactNSBUserinfo(err.Error()))
	}
	if len(data) > asnMaxBytes {
		return nil, fmt.Errorf("下载 ASN 数据库失败: 响应体超过 %d 字节上限", asnMaxBytes)
	}
	return data, nil
}
