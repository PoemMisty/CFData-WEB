package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/cache"
	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/export"
	"github.com/PoemMisty/CFData-WEB/internal/geo"
	"github.com/PoemMisty/CFData-WEB/internal/model"
	"github.com/PoemMisty/CFData-WEB/internal/netx"
	"github.com/PoemMisty/CFData-WEB/internal/proxycheck"
	"github.com/PoemMisty/CFData-WEB/internal/reallink"
	"github.com/PoemMisty/CFData-WEB/internal/remote"
	"github.com/PoemMisty/CFData-WEB/internal/runtimepath"
	"github.com/PoemMisty/CFData-WEB/internal/scan"
	"github.com/PoemMisty/CFData-WEB/internal/speed"
)

// 官方 IP 段与位置数据路径、下载地址。
//
// 与 ws 运行时保持一致：IP 段优先读本地文件，缺失时下载并缓存；位置数据优先
// 使用入库资产，缺失时下载缓存到运行基准目录。
const (
	// officialIPsV4File 是官方 IPv4 段本地缓存文件名。
	officialIPsV4File = "ips-v4.txt"
	// officialIPsV6File 是官方 IPv6 段本地缓存文件名。
	officialIPsV6File = "ips-v6.txt"
	// officialIPsV4URL 是官方 IPv4 段下载地址。
	officialIPsV4URL = "https://ip.609909.xyz/ips-v4.txt"
	// officialIPsV6URL 是官方 IPv6 段下载地址。
	officialIPsV6URL = "https://ip.609909.xyz/ips-v6.txt"
	// locationsAssetPath 是入库的位置数据路径。
	locationsAssetPath = "assets/locations.json"
	// locationsCachePath 是位置数据缺失时的下载缓存路径。
	locationsCachePath = "locations.json"
	// asnAssetPath 是 ASN 数据库相对路径。
	asnAssetPath = "assets/" + geo.DefaultASNFilename
	// asnCachePath 是 ASN 数据库运行基准目录兜底路径（也是自动下载目标）。
	asnCachePath = geo.DefaultASNFilename
	// downloadTimeout 是管理面下载的默认整体超时。
	downloadTimeout = 10 * time.Second
	// asnDownloadTimeout 是 ASN 数据库下载的整体超时。
	//
	// GeoLite2-ASN.mmdb 约十余 MiB，慢网下比普通小文件耗时更长；固定 60s 兜底，
	// 同时仍受 ctx 取消约束（任务取消会立即中止下载）。
	asnDownloadTimeout = 60 * time.Second
	// locationsMaxBytes 是位置数据响应体上限（4 MiB）。
	locationsMaxBytes = 4 << 20
	// asnMaxBytes 是 ASN 数据库响应体上限（64 MiB）。
	asnMaxBytes = 64 << 20
	// nsbInputMaxBytes 是 NSB 网络输入上限（8 MiB）。
	nsbInputMaxBytes = 8 << 20
)

// deps 是 CLI 业务能力与基础设施的可注入 seam。
//
// 生产实现由 defaultDeps 填充；测试替换其中相关字段即可在无外网、无工作区写入的
// 前提下验证管线顺序与参数。
type deps struct {
	// loadConfig 加载配置；默认 config.Load。
	loadConfig func(string) (config.File, error)
	// saveConfig 保存配置；默认 config.Save。
	saveConfig func(string, config.File) error
	// newDialer 构造扫描拨号器；默认按配置 DNS 构造 netx.Dialer。
	newDialer func(config.File) *netx.Dialer
	// newHTTPClient 按配置中的代理与 DNS 构造管理面 HTTP 客户端；默认使用
	// netx.ManagementHTTPClient 并注入配置 DNS 解析器。
	newHTTPClient func(config.File, time.Duration, func(string, ...any)) *http.Client
	// loadLocations 加载位置数据；默认资产优先、缺失下载。
	loadLocations func(context.Context, config.File, func(string, ...any)) scan.LocationLookup
	// officialSource 返回官方 IP 段来源；默认 FileOrURLSource。
	officialSource func(int, *http.Client) scan.Source
	// runOfficial 执行官方扫描；默认 scan.RunOfficial。
	runOfficial func(context.Context, scan.OfficialOptions) ([]model.ScanResult, []model.DataCenterInfo, error)
	// runDetailed 执行官方详细测试；默认 scan.RunDetailedTest。
	runDetailed func(context.Context, scan.DetailedOptions) ([]model.TestResult, error)
	// runNSB 执行非标扫描；默认 scan.RunNSB。
	runNSB func(context.Context, scan.NSBOptions) ([]model.IPTestResult, error)
	// filterReallink 执行链路复验过滤；默认 reallink.Filter。
	//
	// 仅 CLI 在 relink 启用时于测速阶段前调用（对齐 v1），返回保留项用于后续测速。
	filterReallink func(context.Context, []model.IPTestResult, reallink.Options) (reallink.Result, error)
	// parseNSBInputs 解析非标输入；默认 scan.ParseNSBInputs。
	parseNSBInputs func([]byte, int) ([]scan.Endpoint, error)
	// resolveEndpoints 展开域名端点并按端点上报进度；默认
	// scan.ResolveEndpointsWithProgress，onProgress 可为 nil。
	resolveEndpoints func(context.Context, *netx.Dialer, []scan.Endpoint, int, func(done, total int)) ([]scan.Endpoint, error)
	// sortNSBResults 排序非标结果；默认 scan.SortNSBResults。
	sortNSBResults func([]model.IPTestResult, bool)
	// runSpeedBatch 执行批量测速；默认 speed.RunBatch。
	runSpeedBatch func(context.Context, speed.BatchOptions) (speed.BatchResult, error)
	// runCompact 执行 IPv4 精简；默认 scan.RunCompactIPv4。
	runCompact func(context.Context, scan.CompactOptions) (scan.CompactResult, error)
	// writeFileAtomic 原子写文件；默认 scan.WriteFileAtomic。
	writeFileAtomic func(string, []byte) error
	// openASN 打开 ASN 数据库；默认 geo.OpenASN。
	openASN func(string) (*geo.ASNReader, error)
	// ensureASN 确保 ASN 缓存文件存在（缺失时下载并原子写回）；默认 geo.EnsureASNFile。
	ensureASN func(context.Context, string, func(context.Context, string) ([]byte, error)) error
	// fetchASN 下载 ASN 数据库内容；为 nil 时使用默认管理面客户端（含配置代理/DNS）
	// 并按 asnMaxBytes 限制大小。测试可注入 fake 以避免真实网络。
	fetchASN func(context.Context, config.File, string) ([]byte, error)
	// loadNSBInputs 加载非标输入文本；默认按 Mixed→File→SourceURL 拼接并归一化。
	loadNSBInputs func(context.Context, config.File) ([]byte, error)
	// readFile 读取本地文件；默认 os.ReadFile。
	readFile func(string) ([]byte, error)
	// exportOfficialRows 构建官方导出行；默认 export.OfficialRows。
	exportOfficialRows func([]model.ScanResult, []model.TestResult, string) []export.Row
	// exportNSBRows 构建非标导出行；默认 export.NSBRows。
	exportNSBRows func([]model.IPTestResult, string, bool) []export.Row
	// renderExport 应用筛选并渲染导出内容；默认 export.Render。
	renderExport func([]export.Row, export.Options) (string, error)
	// writeExportFile 写出导出文件；默认 export.WriteFile。
	writeExportFile func(string, string, string) (string, error)
	// uploadGitHub 上传到 GitHub；默认 remote.UploadGitHub。
	uploadGitHub func(context.Context, remote.GitHubOptions) (string, error)
	// uploadEdgeTunnel 上传到 EdgeTunnel；默认 remote.UploadEdgeTunnel。
	uploadEdgeTunnel func(context.Context, remote.EdgeTunnelOptions) error
	// checkLatest 检查 GitHub 最新版本；默认 remote.CheckLatest。
	checkLatest func(context.Context, *http.Client, string) (remote.VersionInfo, error)
	// detectProxyCountry 探测当前网络地区/代理标签；默认 proxycheck.DetectCountry。
	detectProxyCountry func(context.Context, *http.Client, string) proxycheck.Detection
	// updateData 下载并原子写回官方数据文件；默认 defaultUpdateData。
	updateData func(context.Context, config.File, func(string, ...any)) error
	// fetchLatestRelease 获取 GitHub 最新 Release 及资产列表；默认 remote.FetchLatestRelease。
	fetchLatestRelease func(context.Context, *http.Client) (remote.ReleaseInfo, error)
	// executable 返回当前可执行文件路径；默认 os.Executable。
	executable func() (string, error)
	// replaceExecutable 原子替换可执行文件并设置可执行权限；默认 replaceExecutableAtomic。
	replaceExecutable func(string, []byte) error
	// restartProcess 以新二进制替换当前进程（argv/环境沿用当前进程）；默认
	// defaultRestartProcess（仅 Linux 实现；测试注入 fake 避免真的 exec）。
	restartProcess func(path string, argv, env []string) error
	// clearCache 清理运行基准目录本地缓存；默认 cache.Clear（基准目录）。
	clearCache func() model.CacheClearResult
}

// defaultDeps 返回填充真实实现的依赖集合。
func defaultDeps() *deps {
	return &deps{
		loadConfig:         config.Load,
		saveConfig:         config.Save,
		newDialer:          defaultDialer,
		newHTTPClient:      defaultHTTPClient,
		loadLocations:      loadLocations,
		officialSource:     officialSource,
		runOfficial:        scan.RunOfficial,
		runDetailed:        scan.RunDetailedTest,
		runNSB:             scan.RunNSB,
		filterReallink:     reallink.Filter,
		parseNSBInputs:     scan.ParseNSBInputs,
		resolveEndpoints:   scan.ResolveEndpointsWithProgress,
		sortNSBResults:     scan.SortNSBResults,
		runSpeedBatch:      speed.RunBatch,
		runCompact:         scan.RunCompactIPv4,
		writeFileAtomic:    scan.WriteFileAtomic,
		openASN:            geo.OpenASN,
		ensureASN:          geo.EnsureASNFile,
		loadNSBInputs:      loadNSBInputs,
		readFile:           os.ReadFile,
		exportOfficialRows: export.OfficialRows,
		exportNSBRows:      export.NSBRows,
		renderExport:       export.Render,
		writeExportFile:    export.WriteFile,
		uploadGitHub:       remote.UploadGitHub,
		uploadEdgeTunnel:   remote.UploadEdgeTunnel,
		checkLatest:        remote.CheckLatest,
		detectProxyCountry: proxycheck.DetectCountry,
		updateData:         defaultUpdateData,
		fetchLatestRelease: remote.FetchLatestRelease,
		executable:         os.Executable,
		replaceExecutable:  replaceExecutableAtomic,
		restartProcess:     defaultRestartProcess,
		clearCache: func() model.CacheClearResult {
			return cache.Clear("")
		},
	}
}

// resolverFor 按配置构造强制使用配置 DNS 的解析器。
//
// 配置为空或全空白时 netx.NewResolver 回退内置默认 DNS（223.5.5.5,8.8.8.8），
// 不再读取系统 DNS；DNSForced 字段仅为兼容保留，不影响强制语义。
func resolverFor(cfg config.File) *netx.Resolver {
	return netx.NewResolver(netx.NormalizeDNSServers(cfg.Network.DNS), cfg.Network.DNSForced)
}

// defaultHTTPClient 按配置代理与 DNS 构造管理面 HTTP 客户端。
func defaultHTTPClient(cfg config.File, timeout time.Duration, logf func(string, ...any)) *http.Client {
	return netx.ManagementHTTPClient(cfg.Network.Proxy, timeout, logf, resolverFor(cfg))
}

// defaultDialer 按配置构造扫描拨号器，语义与 ws dialerFor 一致。
//
// DNS 列表经 netx.NormalizeDNSServers 规范化后传入 netx.NewResolver；空列表自动
// 回退内置默认强制 DNS，全程不使用系统 DNS。
func defaultDialer(cfg config.File) *netx.Dialer {
	return netx.NewDialer(0, resolverFor(cfg))
}

// officialSource 返回官方扫描的 IP 段来源，并注入管理面客户端。
func officialSource(ipType int, client *http.Client) scan.Source {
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

// loadLocations 按“入库资产优先、缺失再下载”的顺序加载位置数据。
//
// 任何失败只写脱敏日志并返回 nil，扫描继续但 DC 位置字段留空。下载使用按配置
// 代理构造的管理面客户端，并在返回前释放空闲连接。
func loadLocations(ctx context.Context, cfg config.File, logf func(string, ...any)) scan.LocationLookup {
	loc, err := geo.LoadLocationsFile(locationsAssetPath)
	if err == nil {
		return loc
	}
	if !errors.Is(err, os.ErrNotExist) {
		logLocationsFailure(logf, "读取", err)
		return nil
	}
	client := defaultHTTPClient(cfg, downloadTimeout, logf)
	defer client.CloseIdleConnections()
	fetch := func(ctx context.Context, url string) ([]byte, error) {
		return fetchBytesLimited(ctx, client, url, locationsMaxBytes)
	}
	loc, err = geo.LoadOrDownloadLocations(ctx, locationsCachePath, fetch)
	if err != nil {
		logLocationsFailure(logf, "加载", err)
		return nil
	}
	return loc
}

// logLocationsFailure 记录位置数据加载失败，并对错误文本脱敏。
//
// 错误可能回显含 userinfo 的下载 URL，统一经 netx.RedactURLUserinfo 剥离凭据后
// 再写入日志；logf 为 nil 时不做任何事。
func logLocationsFailure(logf func(string, ...any), stage string, err error) {
	if logf == nil {
		return
	}
	logf("CLI 官方扫描 %s位置数据失败: %s", stage, netx.RedactURLUserinfo(err.Error()))
}

// redactedError 包装错误并改写展示文本，同时保留原始错误链。
//
// Error() 返回脱敏后的 msg，供日志/文案展示；Unwrap() 返回原始 err，使调用方仍可
// 通过 errors.Is/As 判别底层错误（如 *url.Error）。msg 在构造时已完成脱敏，运行期
// 不再拼接未脱敏内容。
type redactedError struct {
	// msg 是脱敏后的展示文本。
	msg string
	// err 是原始错误，供 errors.Is/As 使用。
	err error
}

// Error 返回脱敏后的展示文本。
func (e *redactedError) Error() string { return e.msg }

// Unwrap 返回原始错误，保留错误链以便 errors.Is/As 判别。
func (e *redactedError) Unwrap() error { return e.err }

// fetchBytesLimited 发起 GET 并返回响应体，要求 2xx 且不超过 limit 字节。
//
// URL 与底层错误文本都可能回显 userinfo，返回前统一经 netx.RedactURLUserinfo
// 脱敏，避免经 main 日志泄露凭据。构造请求/发起请求失败时用 redactedError 包裹，
// 既脱敏展示文本又保留原始错误链，调用方仍可 errors.Is/As 判别底层错误。
func fetchBytesLimited(ctx context.Context, client *http.Client, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, &redactedError{
			msg: fmt.Sprintf("构造下载请求失败: %s", netx.RedactURLUserinfo(err.Error())),
			err: err,
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, &redactedError{
			msg: fmt.Sprintf("下载失败 %s: %s", netx.RedactURLUserinfo(url), netx.RedactURLUserinfo(err.Error())),
			err: err,
		}
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("下载失败: 非 2xx 状态码 %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("读取响应失败: %w", err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("响应体超过 %d 字节上限", limit)
	}
	return data, nil
}

// newNSBSourceClient 构造 NSB 网络输入源的直连 HTTP 客户端。
//
// NSB URL 输入属业务输入，明确不注入管理面代理（对齐 ws defaultNSBFetch 直连）；
// 仍使用 netx.ManagementHTTPClient 以复用“清零环境代理”的语义，避免被
// HTTP_PROXY/HTTPS_PROXY 意外接管。
func newNSBSourceClient(timeout time.Duration, resolvers ...*netx.Resolver) *http.Client {
	return netx.ManagementHTTPClient("", timeout, nil, resolvers...)
}

// readNSBFileLimited 读取 NSB 输入普通文件，拒绝目录/FIFO 等非普通文件并限制大小。
//
// 先 os.Stat 判定普通文件再 os.Open：避免对 FIFO/设备文件执行 Open 造成阻塞
// （Open 命名管道会等待写端）；Open 后再 fstat 复核，缩小 Stat 与 Open 之间被
// 替换为 FIFO 的 TOCTOU 窗口；两次都要求 Mode().IsRegular()。读取多读 1 字节
// 判超限，不做截断解析。
func readNSBFileLimited(path string, limit int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("不是普通文件: %s", path)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	openedInfo, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !openedInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("不是普通文件: %s", path)
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, fmt.Errorf("读取文件失败: %w", err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("文件超过 %d 字节上限", limit)
	}
	return data, nil
}

// loadNSBInputs 按 Mixed → File → SourceURL 顺序加载并清洗、拼接非标输入。
//
// 所有来源都经 scan.CleanNSBText 归一化（去 BOM、CRLF→LF、剔除注释行与纯 CIDR
// 行），再以换行连接；空来源跳过。File 读取要求普通文件并限制 8 MiB；SourceURL
// 使用直连客户端（不注入管理面代理）并限制 8 MiB。任一行以 file:// 开头时返回
// 明确错误，提示改用 --file（CLI 不支持服务端 file://）。读取/下载失败直接返回
// 错误，由命令层给出可读提示。
func loadNSBInputs(ctx context.Context, cfg config.File) ([]byte, error) {
	var parts [][]byte
	if strings.TrimSpace(cfg.NSB.Mixed) != "" {
		parts = append(parts, []byte(cfg.NSB.Mixed))
	}
	if path := strings.TrimSpace(cfg.NSB.File); path != "" {
		data, err := readNSBFileLimited(runtimepath.Resolve(expandHomePath(path)), nsbInputMaxBytes)
		if err != nil {
			return nil, fmt.Errorf("读取非标输入文件失败: %w", err)
		}
		parts = append(parts, data)
	}
	if url := strings.TrimSpace(cfg.NSB.SourceURL); url != "" {
		client := newNSBSourceClient(downloadTimeout, resolverFor(cfg))
		defer client.CloseIdleConnections()
		data, err := fetchBytesLimited(ctx, client, url, nsbInputMaxBytes)
		if err != nil {
			return nil, fmt.Errorf("下载非标输入失败: %w", err)
		}
		parts = append(parts, data)
	}
	return combineNSBText(parts...)
}

// combineNSBText 清洗并拼接多段输入文本，拒绝不支持的 file:// 行。
//
// 每段经 scan.CleanNSBText 去 BOM、CRLF→LF，并剔除行首注释行与纯 CIDR 行；空白
// 段跳过；非空段以单个换行连接。任一来源出现 file:// 行时返回明确错误（CLI 不
// 支持服务端 file://，应改用 --file）。全部为空时返回 (nil, nil)，调用方据此报
// “无输入”。
func combineNSBText(parts ...[]byte) ([]byte, error) {
	normalized := make([]string, 0, len(parts))
	for _, part := range parts {
		text, _ := scan.CleanNSBText(part)
		if strings.TrimSpace(text) == "" {
			continue
		}
		if err := rejectNSBFileURLs(text); err != nil {
			return nil, err
		}
		normalized = append(normalized, text)
	}
	if len(normalized) == 0 {
		return nil, nil
	}
	return []byte(strings.Join(normalized, "\n")), nil
}

// rejectNSBFileURLs 检查清洗后的文本是否包含 file:// 行，返回可读错误。
//
// CLI 不支持读取服务端 file:// 路径（ws 专属能力），必须显式报错而不是静默丢弃，
// 否则用户会误以为输入已生效。
func rejectNSBFileURLs(text string) error {
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
		if strings.HasPrefix(strings.ToLower(line), "file://") {
			return errors.New("CLI 不支持 file:// 输入，请改用 --file 指定本地文件")
		}
	}
	return nil
}

// resolveFallbackPort 返回非标输入缺省端口：>0 原样使用，否则按 TLS 取 443/80。
func resolveFallbackPort(port int, tls bool) int {
	if port > 0 {
		return port
	}
	if tls {
		return 443
	}
	return 80
}

// expandHomePath 展开开头的 ~ 与 ~/；无法获取用户目录时原样返回。
func expandHomePath(path string) string {
	path = strings.TrimSpace(path)
	if path == "~" {
		if home, err := os.UserHomeDir(); err == nil {
			return home
		}
		return path
	}
	if strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, path[2:])
		}
	}
	return path
}

// progressReporter 按阶段与百分比节流输出进度。
//
// 所有方法并发安全；进度仅在启用时输出，且同一阶段内按 >=5% 或 >=1s 的步长
// 节流，避免刷屏。stage 行总是输出（阶段数量有限）。
type progressReporter struct {
	// mu 保护 last/lastPct/stage。
	mu sync.Mutex
	// w 是输出端点。
	w io.Writer
	// enabled 表示是否输出。
	enabled bool
	// last 是上次输出进度的时间。
	last time.Time
	// lastPct 是上次输出的整数百分比。
	lastPct int
	// current 是当前阶段名。
	current string
}

// newProgressReporter 构造进度输出器；enabled=false 时所有方法为 no-op。
func newProgressReporter(w io.Writer, enabled bool) *progressReporter {
	return &progressReporter{w: w, enabled: enabled}
}

// stage 开始新阶段并输出一行阶段提示。
func (p *progressReporter) stage(format string, args ...any) {
	if p == nil || !p.enabled {
		return
	}
	p.mu.Lock()
	p.current = fmt.Sprintf(format, args...)
	p.last = time.Time{}
	p.lastPct = -1
	p.mu.Unlock()
	_, _ = fmt.Fprintf(p.w, "[%s]\n", p.current)
}

// progress 记录一次进度；按百分比与时间节流输出。
func (p *progressReporter) progress(done, total int) {
	if p == nil || !p.enabled || total <= 0 {
		return
	}
	pct := done * 100 / total
	if pct > 100 {
		pct = 100
	}
	p.mu.Lock()
	should := done >= total || p.lastPct < 0 || pct >= p.lastPct+5 || time.Since(p.last) >= time.Second
	if should {
		p.lastPct = pct
		p.last = time.Now()
	}
	stage := p.current
	p.mu.Unlock()
	if should {
		_, _ = fmt.Fprintf(p.w, "[%s] %d/%d (%d%%)\n", stage, done, total, pct)
	}
}

// progressFunc 返回适配扫描/测速回调的进度函数。
func (p *progressReporter) progressFunc() func(done, total int) {
	return func(done, total int) { p.progress(done, total) }
}
