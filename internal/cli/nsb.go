package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/geo"
	"github.com/PoemMisty/CFData-WEB/internal/model"
	"github.com/PoemMisty/CFData-WEB/internal/netx"
	"github.com/PoemMisty/CFData-WEB/internal/reallink"
	"github.com/PoemMisty/CFData-WEB/internal/runtimepath"
	"github.com/PoemMisty/CFData-WEB/internal/scan"
)

// nsbFlags 是 nsb 子命令的专属参数。
type nsbFlags struct {
	// file 是输入文件路径。
	file string
	// sourceURL 是网络输入 URL。
	sourceURL string
	// mixed 是内联混合输入文本。
	mixed string
	// fallbackPort 是输入缺省端口。
	fallbackPort int
	// threads 是扫描并发。
	threads int
	// tls 表示启用 TLS。
	tls bool
	// delay 是延迟阈值（毫秒）。
	delay int
	// dc 是目标数据中心。
	dc string
	// resultLimit 是结果上限。
	resultLimit int
	// compact 表示精简导出字段。
	compact bool
	// speedURL 是测速地址。
	speedURL string
	// speedThreads 是测速并发。
	speedThreads int
	// speedMin 是测速合格下限。
	speedMin float64
	// speedLimit 是测速结果上限。
	speedLimit int
	// export 是共享导出参数。
	export exportFlags
	// upload 是共享上传参数。
	upload uploadFlags
}

// registerNSBFlags 注册 nsb 专属参数。
func registerNSBFlags(fs *flag.FlagSet, f *nsbFlags) {
	fs.StringVar(&f.file, "file", "", "非标输入文件路径")
	fs.StringVar(&f.sourceURL, "source-url", "", "非标网络输入 URL")
	fs.StringVar(&f.mixed, "mixed", "", "内联混合输入文本")
	fs.IntVar(&f.fallbackPort, "fallback-port", 0, "输入缺省端口（0 按 TLS 取 443/80）")
	fs.IntVar(&f.threads, "threads", 0, "扫描并发数")
	fs.BoolVar(&f.tls, "tls", true, "启用 TLS")
	fs.IntVar(&f.delay, "delay", 0, "延迟阈值（毫秒）")
	fs.StringVar(&f.dc, "dc", "", "指定数据中心")
	fs.IntVar(&f.resultLimit, "result-limit", 0, "结果上限")
	fs.BoolVar(&f.compact, "compact", false, "导出精简字段")
	fs.StringVar(&f.speedURL, "speed-url", "", "测速地址")
	fs.IntVar(&f.speedThreads, "speed-threads", 0, "测速并发数")
	fs.Float64Var(&f.speedMin, "speed-min", 0, "测速合格下限（MB/s）")
	fs.IntVar(&f.speedLimit, "speed-limit", 0, "测速结果上限（0 关闭测速）")
	registerExportFlags(fs, &f.export)
	registerUploadFlags(fs, &f.upload)
}

// applyNSBFlags 把显式参数写入配置副本；--upload 非法时返回错误。
func applyNSBFlags(cfg *config.File, fs *flag.FlagSet, f nsbFlags) error {
	v := newFlagVisitor(fs)
	if v.has("file") {
		cfg.NSB.File = strings.TrimSpace(f.file)
	}
	if v.has("source-url") {
		cfg.NSB.SourceURL = strings.TrimSpace(f.sourceURL)
	}
	if v.has("mixed") {
		cfg.NSB.Mixed = f.mixed
	}
	if v.has("fallback-port") {
		cfg.NSB.FallbackPort = f.fallbackPort
	}
	if v.has("threads") {
		cfg.NSB.Threads = f.threads
	}
	if v.has("tls") {
		cfg.NSB.TLS = f.tls
	}
	if v.has("delay") {
		cfg.NSB.Delay = f.delay
	}
	if v.has("dc") {
		cfg.NSB.DC = strings.TrimSpace(f.dc)
	}
	if v.has("result-limit") {
		cfg.NSB.ResultLimit = f.resultLimit
	}
	if v.has("compact") {
		cfg.NSB.Compact = f.compact
		// --compact 双向同步导出字段：true→compact、false→all。显式 --fields 优先，
		// 避免覆盖用户选择；否则显式 --compact=false 仍会残留默认精简字段。
		if !v.has("fields") {
			if f.compact {
				cfg.Output.Export.Fields = "compact"
			} else {
				cfg.Output.Export.Fields = "all"
			}
		}
	}
	if v.has("speed-url") {
		cfg.NSB.Speed.URL = strings.TrimSpace(f.speedURL)
	}
	if v.has("speed-threads") {
		cfg.NSB.Speed.Threads = f.speedThreads
	}
	if v.has("speed-min") {
		cfg.NSB.Speed.MinMB = f.speedMin
	}
	if v.has("speed-limit") {
		cfg.NSB.Speed.Limit = f.speedLimit
	}
	applyExportFlags(&cfg.Output.Export, v, f.export)
	return applyUploadFlags(&cfg.Output, v, f.upload)
}

// runNSBCommand 解析并执行 nsb 子命令。
func (a *app) runNSBCommand(ctx context.Context, args []string, version string) error {
	fs := a.newFlagSet("nsb")
	var g globalFlags
	registerGlobalFlags(fs, &g)
	var f nsbFlags
	registerNSBFlags(fs, &f)
	fs.Usage = func() {
		fmt.Fprintln(a.errOut, "用法: cfdata nsb [参数] [全局参数]")
		fs.PrintDefaults()
	}
	if done, err := a.parseCommandFlags(fs, args, &g, version); done {
		return err
	}
	cfg, err := a.loadConfig(fs, &g)
	if err != nil {
		return err
	}
	if err := applyNSBFlags(&cfg, fs, f); err != nil {
		return err
	}
	cfg.Mode = config.ModeNSB
	if err := config.Validate(cfg); err != nil {
		return fmt.Errorf("配置校验失败: %w", err)
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("nsb 不接受多余参数: %s", strings.Join(fs.Args(), " "))
	}
	return a.executeNSB(ctx, cfg)
}

// executeNSB 执行非标加载 → 扫描 → 可选测速 → 排序 → 导出/上传管线。
func (a *app) executeNSB(ctx context.Context, cfg config.File) error {
	if err := a.ensureProxyCountry(ctx, cfg); err != nil {
		return err
	}
	reporter := newProgressReporter(a.out, cfg.Runtime.Progress)
	reporter.stage("非标扫描：加载输入与位置数据")
	content, err := a.deps.loadNSBInputs(ctx, cfg)
	if err != nil {
		return fmt.Errorf("加载非标输入失败: %w", err)
	}
	fallbackPort := resolveFallbackPort(cfg.NSB.FallbackPort, cfg.NSB.TLS)
	eps, err := a.deps.parseNSBInputs(content, fallbackPort)
	if err != nil {
		return fmt.Errorf("解析非标输入失败: %w", err)
	}
	if len(eps) == 0 {
		return errors.New("没有可用的非标输入目标")
	}
	dialer := a.deps.newDialer(cfg)
	reporter.stage("非标扫描：解析域名")
	// 每域名不限制解析出的 IP（maxIPs=0，对齐 ws）；结果上限仍由 NSBOptions.ResultLimit 控制。
	resolved, err := a.deps.resolveEndpoints(ctx, dialer, eps, 0, reporter.progressFunc())
	if err != nil {
		return fmt.Errorf("解析非标目标失败: %w", err)
	}
	if len(resolved) == 0 {
		return errors.New("没有可用的非标输入目标")
	}
	results, err := a.runNSBScan(ctx, cfg, resolved, dialer, reporter)
	if err != nil {
		return err
	}
	// 自动链路复验：对齐 v1，在扫描（已应用结果上限）之后、测速之前剔除不可用项。
	// 仅 CLI 执行；Web/NSB 页保持手动「链路复验」按钮（有意差异）。
	results, err = a.applyNSBReallink(ctx, cfg, results, dialer, reporter)
	if err != nil {
		return err
	}
	// 只要配置了结果上限（默认 5）就测速；Threads<=0 由 speed.RunBatch 视为 1，
	// 与官方“仅看 Limit>0”保持一致，避免默认配置下静默跳过测速。
	speedEnabled := cfg.NSB.Speed.Limit > 0
	if speedEnabled {
		sp := cfg.NSB.Speed
		// 仅在真正测速时探测/解析地址；覆盖内存值不写盘，显式地址原样保留。
		sp.URL = a.prepareSpeedURL(ctx, cfg, sp)
		measurements, err := a.runSpeedStage(ctx, speedStageOptions{
			speed:    sp,
			items:    nsbSpeedItems(results),
			dialer:   dialer,
			reporter: reporter,
			tls:      cfg.NSB.TLS,
			stage:    "非标测速",
		})
		if err != nil {
			return err
		}
		results = mergeNSBMeasurements(results, measurements, cfg.NSB.Speed.MinMB)
	}
	a.deps.sortNSBResults(results, speedEnabled)
	rows := a.deps.exportNSBRows(results, cfg.Scan.Mode, nsbIncludeSpeed(results))
	reporter.stage("非标导出与上传")
	return a.exportResults(ctx, cfg, rows, cfg.NSB.Speed.MinMB)
}

// nsbReallinkHost 返回本次自动复验是否启用及其探针域名。
//
// 仅当 relink 启用（cfg.NSB.Relink）时返回 enabled=true；域名统一经
// config.ResolveRelinkHost 解析：auto/空串/旧字面内置域名回退内置探针域名，
// 自定义域名去空白后原样返回，避免把代号 auto 当作 SNI/Host 传给复验过滤器。
func nsbReallinkHost(cfg config.File) (host string, enabled bool) {
	if !cfg.NSB.Relink {
		return "", false
	}
	return config.ResolveRelinkHost(cfg.NSB.RelinkHost), true
}

// applyNSBReallink 在测速前对非标扫描结果执行自动链路复验（仅 CLI，对齐 v1）。
//
// 未启用或结果为空时原样返回；启用时调用注入的 filterReallink 剔除不可用项，
// 并发固定为 reallink.DefaultThreads（10），有意不复用 cfg.NSB.Threads（默认
// 100）：链路复验为真实 TCP/TLS/HTTP 探针，高并发易触发上游 429。打印复验摘要
// 并返回保留项。过滤失败（含 ctx 取消）经错误上抛由调用方处理，不 panic。
//
// 触发连续 429 限流（res.RateLimited）时优先于“保留为空”判断：返回固定的安全
// 限流错误（含 429、限流次数与未复验项中止含义，不含原始 detail），不打印“链路
// 复验完成”、不应用部分 Kept、不进入后续测速/导出。这是与 WS 的有意差异：WS
// 保留原有结果与 CSV 不应用新结果，CLI 则直接非零退出以显式告知未完成。
//
// 非限流场景下过滤后为空返回固定文案错误，令 CLI 以非零码结束。
func (a *app) applyNSBReallink(ctx context.Context, cfg config.File, results []model.IPTestResult, dialer *netx.Dialer, reporter *progressReporter) ([]model.IPTestResult, error) {
	host, enabled := nsbReallinkHost(cfg)
	if !enabled || len(results) == 0 {
		return results, nil
	}
	reporter.stage("非标链路复验")
	a.printf("开始链路复验: %d 条，探针=%s\n", len(results), host)
	res, err := a.deps.filterReallink(ctx, results, reallink.Options{
		Host:       host,
		Threads:    reallink.DefaultThreads,
		Dialer:     dialer,
		OnProgress: reporter.progressFunc(),
	})
	if err != nil {
		return nil, fmt.Errorf("链路复验失败: %w", err)
	}
	// 限流提前停止必须优先于 Kept 判空：即便部分 Kept 非空也不是完整复验结果，
	// 不得当作成功结果继续测速/导出，也不得静默丢弃未复验项。
	if res.RateLimited {
		return nil, nsbReallinkRateLimitError(len(results), res)
	}
	a.printf("链路复验完成: 可用 %d / 不可用 %d\n", len(res.Kept), len(res.Removed))
	if len(res.Kept) == 0 {
		return nil, errors.New("链路复验后未发现可用 IP")
	}
	return res.Kept, nil
}

// nsbReallinkRateLimitError 构造 CLI 链路复验触发 429 限流停止时的固定安全错误。
//
// 文案只含固定提示与安全计数（已复验/保留/剔除/限流次数），不包含原始失败 detail、
// 探针域名或网络地址；明确说明已中止后续流程且不会应用部分或未复验结果。
func nsbReallinkRateLimitError(total int, res reallink.Result) error {
	rateLimited := res.RateLimitCount
	if fromFailures := reallink.CountRateLimitedFailures(res.Failures); fromFailures > rateLimited {
		rateLimited = fromFailures
	}
	completed := len(res.Kept) + len(res.Removed)
	return fmt.Errorf(
		"链路复验触发速率限制（429），已中止且不会应用部分结果（已复验 %d/%d，保留 %d 个，剔除 %d 个，限流 %d 次）；未复验项未处理，请稍后重试或更换网络环境",
		completed, total, len(res.Kept), len(res.Removed), rateLimited,
	)
}

// runNSBScan 执行非标扫描，包含 ASN 与位置数据装配。
func (a *app) runNSBScan(ctx context.Context, cfg config.File, endpoints []scan.Endpoint, dialer *netx.Dialer, reporter *progressReporter) ([]model.IPTestResult, error) {
	locations := a.deps.loadLocations(ctx, cfg, a.logf)
	asn, closeASN := a.openASNWithFallback(ctx, cfg)
	defer closeASN()
	reporter.stage("非标扫描：扫描中")
	results, err := a.deps.runNSB(ctx, scan.NSBOptions{
		Endpoints:   endpoints,
		Threads:     cfg.NSB.Threads,
		TLS:         cfg.NSB.TLS,
		Delay:       time.Duration(cfg.NSB.Delay) * time.Millisecond,
		ScanMode:    cfg.Scan.Mode,
		TargetDC:    cfg.NSB.DC,
		ResultLimit: cfg.NSB.ResultLimit,
		Locations:   locations,
		ASN:         asn,
		Dialer:      dialer,
		OnProgress:  reporter.progressFunc(),
	})
	if err != nil {
		return nil, fmt.Errorf("非标扫描失败: %w", err)
	}
	return results, nil
}

// openASNWithFallback 按“资产目录优先、运行基准目录兜底、缺失自动下载”打开 ASN 数据库。
//
// 打开顺序：
//  1. runtimepath.Resolve("assets/GeoLite2-ASN.mmdb")；
//  2. runtimepath.Resolve("GeoLite2-ASN.mmdb")（运行基准目录缓存）。
//
// 仅当两个候选都打不开且缓存错误为 os.ErrNotExist 时，才经管理面客户端下载到运行
// 基准目录缓存路径（不写 assets/ 资产目录）；缓存已存在但损坏时不重下、不覆盖。
// 下载前经 logf 输出清晰提示；下载/打开失败统一汇总为一条脱敏告警（下载提示本身
// 另计），返回 nil 时扫描继续但不回填 ASN。返回的清理函数总是非 nil，调用方应
// defer 调用。
func (a *app) openASNWithFallback(ctx context.Context, cfg config.File) (scan.ASNLookup, func()) {
	assetPath := runtimepath.Resolve(asnAssetPath)
	cachePath := runtimepath.Resolve(asnCachePath)
	failures := make([]string, 0, 3)
	var cacheErr error
	for index, path := range []string{assetPath, cachePath} {
		reader, err := a.deps.openASN(path)
		if err == nil {
			return reader, func() { _ = reader.Close() }
		}
		if index == 1 {
			cacheErr = err
		}
		failures = append(failures, fmt.Sprintf("%s: %s", path, err.Error()))
	}
	if errors.Is(cacheErr, os.ErrNotExist) {
		if a.logf != nil {
			a.logf("本地 %s 不存在，正在下载到 %s...", geo.DefaultASNFilename, cachePath)
		}
		ensure := a.deps.ensureASN
		if ensure == nil {
			ensure = geo.EnsureASNFile
		}
		if err := ensure(ctx, asnCachePath, a.asnFetcher(cfg)); err != nil {
			failures = append(failures, fmt.Sprintf("自动下载失败: %s", netx.RedactURLUserinfo(err.Error())))
		} else if reader, err := a.deps.openASN(cachePath); err == nil {
			return reader, func() { _ = reader.Close() }
		} else {
			failures = append(failures, fmt.Sprintf("%s: %s", cachePath, err.Error()))
		}
	}
	if len(failures) > 0 && a.logf != nil {
		a.logf("CLI 非标扫描打开 ASN 数据库失败（候选 %s）: %s", strings.Join([]string{assetPath, cachePath}, ", "), netx.RedactURLUserinfo(strings.Join(failures, "; ")))
	}
	return nil, func() {}
}

// asnFetcher 返回按配置下载 ASN 数据库的 fetch 函数。
//
// 测试可注入 deps.fetchASN 以避免真实网络；默认使用 defaultHTTPClient（含配置代理
// 与强制 DNS）并按 asnMaxBytes 限制响应体，返回前释放空闲连接。fetchBytesLimited
// 已对 URL userinfo 脱敏，调用方只需再对最终汇总日志脱敏。
func (a *app) asnFetcher(cfg config.File) func(context.Context, string) ([]byte, error) {
	if a.deps.fetchASN != nil {
		return func(ctx context.Context, url string) ([]byte, error) {
			return a.deps.fetchASN(ctx, cfg, url)
		}
	}
	return func(ctx context.Context, url string) ([]byte, error) {
		client := defaultHTTPClient(cfg, asnDownloadTimeout, a.logf)
		defer client.CloseIdleConnections()
		return fetchBytesLimited(ctx, client, url, asnMaxBytes)
	}
}
