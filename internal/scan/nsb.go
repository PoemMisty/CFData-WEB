package scan

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/model"
	"github.com/PoemMisty/CFData-WEB/internal/netx"
	"github.com/PoemMisty/CFData-WEB/internal/pool"
)

// NSB 扫描常量。
const (
	// nsbLatencyAttempts 是 tcping 每个端点的握手尝试次数。
	nsbLatencyAttempts = 3
	// nsbItemTimeout 是单个端点扫描（含 3 次握手 + 1 次 trace）的总超时。
	nsbItemTimeout = 10 * time.Second
	// failureTargetDCMismatch 表示 trace 的 colo 与目标数据中心不一致。
	failureTargetDCMismatch = "target_dc_mismatch"
)

// ASNLookup 抽象 ASN 查询；*geo.ASNReader 满足该接口。
type ASNLookup interface {
	// Lookup 按 IP 查询 ASN 编号与组织名，第三个返回值表示是否命中。
	Lookup(ip string) (number, org string, ok bool)
}

// NSBOptions 是 NSB 扫描参数。
type NSBOptions struct {
	// Endpoints 是已展开的端点列表。
	Endpoints []Endpoint
	// Threads 是并发数；<=0 视为 1。
	Threads int
	// TLS 决定 trace 使用 http 还是 https（沿用 legacy 的显式开关）。
	TLS bool
	// Delay 是延迟阈值；0 表示不筛选。
	Delay time.Duration
	// ScanMode 是扫描方式（tcping/httping）；空视为 tcping。
	ScanMode string
	// TargetDC 是目标数据中心；空表示不限制（大小写不敏感）。
	TargetDC string
	// ResultLimit 是接受结果上限，必须 >0；达到后停止派发。
	ResultLimit int
	// Locations 是数据中心位置查询；nil 时位置字段留空。
	Locations LocationLookup
	// ASN 是 ASN 查询；nil 时不查询。
	ASN ASNLookup
	// Dialer 是统一注入的拨号器，必填。
	Dialer *netx.Dialer
	// Prober 是 trace 抓取实现；nil 时使用 NetxTraceProber{}。
	Prober TraceProber
	// OnProgress 是进度回调（done/total），由 pool 串行化。
	//
	// 与 OnResult、OnFailure 分属不同锁或执行路径，彼此可能并发；实现需自行同步、
	// 快速返回，禁止在回调中反向调用扫描 API。
	OnProgress func(done, total int)
	// OnResult 是成功结果回调，在收集器互斥锁内串行调用。
	//
	// 与 OnFailure 互斥（同一收集器锁）、与 OnProgress 可能并发；实现需自行同步、快速返回，禁止反向调用
	// 扫描 API（避免死锁/背压）。
	OnResult func(model.IPTestResult)
	// OnFailure 是可选的失败回调，在收集器互斥锁内串行调用。
	//
	// 与 OnResult 互斥（同一收集器锁）、与 OnProgress 可能并发；实现需自行同步、快速返回，禁止反向调用
	// 扫描 API。
	OnFailure func(ep Endpoint, reason, detail string)
}

// RunNSB 执行非标扫描。
//
// 通过 pool.RunLimited 严格限制“已接受结果数 ≤ ResultLimit”，达到上限后停止
// 派发新端点。单端点总超时 nsbItemTimeout；成功结果回调 OnResult，失败经
// OnFailure 上报。取消时返回已收集结果与 ctx.Err()；无端点返回空切片与 nil。
// 结果按完成顺序返回，调用方可再调用 SortNSBResults 排序。
func RunNSB(ctx context.Context, opts NSBOptions) ([]model.IPTestResult, error) {
	if err := validateNSBOptions(opts); err != nil {
		return nil, err
	}
	if len(opts.Endpoints) == 0 {
		return []model.IPTestResult{}, nil
	}
	threads := opts.Threads
	if threads <= 0 {
		threads = 1
	}
	prober := opts.Prober
	if prober == nil {
		prober = NetxTraceProber{}
	}
	scanMode := opts.ScanMode
	if scanMode == "" {
		scanMode = model.ScanModeTCPing
	}
	collect := newNSBCollector(opts)
	err := pool.RunLimited(ctx, len(opts.Endpoints), threads, opts.ResultLimit, opts.OnProgress,
		func(ctx context.Context, idx int) bool {
			if ctx.Err() != nil {
				return false
			}
			ep := opts.Endpoints[idx]
			itemCtx, cancel := context.WithTimeout(ctx, nsbItemTimeout)
			defer cancel()
			res, reason, detail, ok := scanNSBOne(itemCtx, opts, prober, scanMode, ep)
			if ok {
				collect.add(res)
				return true
			}
			if reason != "" && ctx.Err() == nil {
				collect.failure(ep, reason, detail)
			}
			return false
		})
	return collect.snapshot(), err
}

// validateNSBOptions 校验必填项与端点取值范围。
func validateNSBOptions(opts NSBOptions) error {
	if opts.ResultLimit <= 0 {
		return fmt.Errorf("scan: NSB ResultLimit 必须为正整数，实际 %d", opts.ResultLimit)
	}
	if opts.Dialer == nil {
		return fmt.Errorf("scan: NSB 扫描必须提供 Dialer")
	}
	for i, ep := range opts.Endpoints {
		if strings.TrimSpace(ep.Host) == "" {
			return fmt.Errorf("scan: NSB 第 %d 个端点 Host 为空", i)
		}
		if !isValidPort(ep.Port) {
			return fmt.Errorf("scan: NSB 第 %d 个端点端口非法: %d", i, ep.Port)
		}
	}
	return nil
}

// scanNSBOne 按扫描方式探测单个端点。
// ok=false 且 reason="" 表示因取消而跳过；reason 非空表示真实失败。
func scanNSBOne(ctx context.Context, opts NSBOptions, prober TraceProber, scanMode string, ep Endpoint) (model.IPTestResult, string, string, bool) {
	if scanMode == model.ScanModeHTTPing {
		return scanNSBHTTP(ctx, opts, prober, ep)
	}
	return scanNSBTCP(ctx, opts, prober, ep)
}

// scanNSBTCP 执行 3 次 TCPing 后再抓一次 trace，统计平均握手与丢包率。
func scanNSBTCP(ctx context.Context, opts NSBOptions, prober TraceProber, ep Endpoint) (model.IPTestResult, string, string, bool) {
	success, total := 0, time.Duration(0)
	var lastErr error
	for i := 0; i < nsbLatencyAttempts; i++ {
		if ctx.Err() != nil {
			return model.IPTestResult{}, "", "", false
		}
		lat, err := netx.TCPing(ctx, netx.ProbeOptions{
			IP: ep.Host, Port: ep.Port, Timeout: model.DefaultTimeout, Dialer: opts.Dialer,
		})
		if err != nil {
			lastErr = err
			continue
		}
		if opts.Delay > 0 && lat > opts.Delay {
			lastErr = fmt.Errorf("latency %s 超过阈值 %s", lat, opts.Delay)
			continue
		}
		success++
		total += lat
	}
	if ctx.Err() != nil {
		return model.IPTestResult{}, "", "", false
	}
	if success == 0 {
		detail := fmt.Sprintf("%d次连接均失败或超过延迟阈值", nsbLatencyAttempts)
		if lastErr != nil {
			detail += ": " + lastErr.Error()
		}
		return model.IPTestResult{}, failureTCPConnectFailed, detail, false
	}
	tr, reason, detail, ok := fetchNSBTrace(ctx, opts, prober, ep)
	if !ok {
		return model.IPTestResult{}, reason, detail, false
	}
	latency := total / time.Duration(success)
	loss := float64(nsbLatencyAttempts-success) / float64(nsbLatencyAttempts)
	res, reason, detail := buildNSBResult(opts, ep, tr, latency, loss)
	if reason != "" {
		return model.IPTestResult{}, reason, detail, false
	}
	return res, "", "", true
}

// scanNSBHTTP 执行单次 trace，按连接耗时 + TTFB 双预检判定延迟。
func scanNSBHTTP(ctx context.Context, opts NSBOptions, prober TraceProber, ep Endpoint) (model.IPTestResult, string, string, bool) {
	tr, reason, detail, ok := fetchNSBTrace(ctx, opts, prober, ep)
	if !ok {
		return model.IPTestResult{}, reason, detail, false
	}
	if opts.Delay > 0 {
		eff := time.Duration(float64(opts.Delay) * model.LatencyMultiplier(model.ScanModeHTTPing, opts.TLS))
		if tr.DialLatency > eff {
			return model.IPTestResult{}, failureDelayExceeded,
				fmt.Sprintf("connect=%dms, limit=%dms", tr.DialLatency.Milliseconds(), eff.Milliseconds()), false
		}
		if tr.Latency > eff {
			return model.IPTestResult{}, failureDelayExceeded,
				fmt.Sprintf("ttfb=%dms, limit=%dms", tr.Latency.Milliseconds(), eff.Milliseconds()), false
		}
	}
	res, reason, detail := buildNSBResult(opts, ep, tr, tr.Latency, 0)
	if reason != "" {
		return model.IPTestResult{}, reason, detail, false
	}
	return res, "", "", true
}

// fetchNSBTrace 抓取一次 trace，并按 ctx/错误分类返回。
func fetchNSBTrace(ctx context.Context, opts NSBOptions, prober TraceProber, ep Endpoint) (*netx.TraceResult, string, string, bool) {
	tr, err := prober.FetchTrace(ctx, nsbTraceOptions(opts, ep, model.DefaultMaxDuration))
	if err != nil {
		if ctx.Err() != nil {
			return nil, "", "", false
		}
		reason, detail := classifyTraceFailure(err, tr)
		return nil, reason, detail, false
	}
	if tr == nil {
		return nil, failureTraceRequestFailed, "trace 结果为空", false
	}
	return tr, "", "", true
}

// nsbTraceOptions 构造 NSB trace 请求；TLS 由 opts.TLS 决定而非端口。
func nsbTraceOptions(opts NSBOptions, ep Endpoint, timeout time.Duration) netx.TraceOptions {
	scheme := "http"
	if opts.TLS {
		scheme = "https"
	}
	return netx.TraceOptions{
		IP:      ep.Host,
		Port:    ep.Port,
		Timeout: timeout,
		Dialer:  opts.Dialer,
		URL:     scheme + "://" + netx.TraceURL,
	}
}

// buildNSBResult 校验 trace 并组装 IPTestResult（位置/ASN 可选回填）。
func buildNSBResult(opts NSBOptions, ep Endpoint, tr *netx.TraceResult, latency time.Duration, loss float64) (model.IPTestResult, string, string) {
	trace := tr.Trace
	colo := strings.TrimSpace(trace["colo"])
	if colo == "" {
		return model.IPTestResult{}, failureTraceMissingColo, "trace 中未返回 colo 字段"
	}
	if target := strings.TrimSpace(opts.TargetDC); target != "" && !strings.EqualFold(colo, target) {
		return model.IPTestResult{}, failureTargetDCMismatch,
			fmt.Sprintf("colo=%s, target=%s", colo, target)
	}
	res := model.IPTestResult{
		IP:            ep.Host,
		OriginalInput: ep.OriginalInput,
		Port:          ep.Port,
		DataCenter:    colo,
		LocCode:       trace["loc"],
		Latency:       fmt.Sprintf("%dms", latency.Milliseconds()),
		LossRate:      loss,
		TCPDuration:   latency,
		OutboundIP:    trace["ip"],
		IPType:        model.IPType(trace["ip"]),
		VisitScheme:   trace["visit_scheme"],
		TLSVersion:    trace["tls"],
		SNI:           trace["sni"],
		HTTPVersion:   trace["http"],
		Warp:          trace["warp"],
		Gateway:       trace["gateway"],
		RBI:           trace["rbi"],
		Kex:           trace["kex"],
		Timestamp:     trace["ts"],
	}
	if opts.Locations != nil {
		if loc, ok := opts.Locations.Lookup(colo); ok {
			res.Region = loc.Region
			res.City = loc.City
		}
	}
	if opts.ASN != nil {
		if number, org, ok := opts.ASN.Lookup(trace["ip"]); ok {
			res.ASNNumber = number
			res.ASNOrg = org
		}
	}
	return res, "", ""
}

// SortNSBResults 按 legacy 规则排序（原地）。
//
// speedTest=false：LossRate 升序 → TCPDuration 升序。
// speedTest=true：SpeedQualified(true 先) → LossRate 升序 → SpeedTested(true 先)
// → 双方均 qualified 时 DownloadSpeed 降序 → TCPDuration 升序。
//
// 使用稳定排序，相等键保持完成顺序，较 legacy 的非稳定排序更具确定性。
func SortNSBResults(results []model.IPTestResult, speedTest bool) {
	if speedTest {
		sort.SliceStable(results, func(i, j int) bool {
			a, b := results[i], results[j]
			if a.SpeedQualified != b.SpeedQualified {
				return a.SpeedQualified
			}
			if a.LossRate != b.LossRate {
				return a.LossRate < b.LossRate
			}
			if a.SpeedTested != b.SpeedTested {
				return a.SpeedTested
			}
			if a.SpeedQualified && a.DownloadSpeed != b.DownloadSpeed {
				return a.DownloadSpeed > b.DownloadSpeed
			}
			return a.TCPDuration < b.TCPDuration
		})
		return
	}
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].LossRate != results[j].LossRate {
			return results[i].LossRate < results[j].LossRate
		}
		return results[i].TCPDuration < results[j].TCPDuration
	})
}

// NSBCSVHeaders 返回 NSB 导出表头；compact 为 16 列，full 为 25 列。
func NSBCSVHeaders(compact bool) []string {
	base := []string{
		"IP地址", "端口号", "TLS", "丢包率", "扫描方式", "网络延迟", "下载速度",
		"出站IP", "IP类型", "原始输入", "数据中心", "源IP位置", "地区", "城市",
		"ASN号码", "ASN组织",
	}
	if compact {
		return base
	}
	full := append([]string(nil), base...)
	return append(full, "访问协议", "TLS版本", "SNI", "HTTP版本", "WARP", "Gateway", "RBI", "密钥交换", "时间戳")
}

// NSBCSVRow 返回单行导出数据，字段与 legacy nsbCSVRow 一致。
//
// includeSpeed 为 true 时优先使用 SpeedText；为空时已测速输出 "%.2fMB/s"
// （DownloadSpeed 单位即 MB/s），未测速输出“未测速”；否则为 "-"。
func NSBCSVRow(r model.IPTestResult, includeSpeed, compact bool, scanMode string) []string {
	speed := "-"
	if includeSpeed {
		speed = r.SpeedText
		if strings.TrimSpace(speed) == "" {
			if r.SpeedTested {
				speed = fmt.Sprintf("%.2fMB/s", r.DownloadSpeed)
			} else {
				speed = "未测速"
			}
		}
	}
	row := []string{
		r.IP,
		strconv.Itoa(r.Port),
		strconv.FormatBool(r.VisitScheme == "https"),
		fmt.Sprintf("%.0f%%", r.LossRate*100),
		nsbScanModeLabel(scanMode),
		r.Latency,
		speed,
		r.OutboundIP,
		r.IPType,
		r.OriginalInput,
		r.DataCenter,
		r.LocCode,
		r.Region,
		r.City,
		fallbackDash(r.ASNNumber),
		fallbackDash(r.ASNOrg),
	}
	if compact {
		return row
	}
	return append(row,
		r.VisitScheme, r.TLSVersion, r.SNI, r.HTTPVersion,
		r.Warp, r.Gateway, r.RBI, r.Kex, r.Timestamp,
	)
}

// nsbScanModeLabel 返回扫描方式标签。
func nsbScanModeLabel(scanMode string) string {
	if scanMode == model.ScanModeHTTPing {
		return "HTTPing"
	}
	return "TCPing"
}

// fallbackDash 空值时返回 "-"。
func fallbackDash(value string) string {
	if strings.TrimSpace(value) == "" {
		return "-"
	}
	return value
}

// nsbCollector 串行收集 NSB 结果并回调。
type nsbCollector struct {
	mu        sync.Mutex
	results   []model.IPTestResult
	onResult  func(model.IPTestResult)
	onFailure func(ep Endpoint, reason, detail string)
}

// newNSBCollector 基于参数构造收集器。
func newNSBCollector(opts NSBOptions) *nsbCollector {
	return &nsbCollector{onResult: opts.OnResult, onFailure: opts.OnFailure}
}

// add 追加成功结果并回调 OnResult。
func (c *nsbCollector) add(res model.IPTestResult) {
	c.mu.Lock()
	c.results = append(c.results, res)
	if c.onResult != nil {
		c.onResult(res)
	}
	c.mu.Unlock()
}

// failure 上报失败（可选回调）。
func (c *nsbCollector) failure(ep Endpoint, reason, detail string) {
	c.mu.Lock()
	if c.onFailure != nil {
		c.onFailure(ep, reason, detail)
	}
	c.mu.Unlock()
}

// snapshot 返回结果副本（非 nil）。
func (c *nsbCollector) snapshot() []model.IPTestResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]model.IPTestResult, len(c.results))
	copy(out, c.results)
	return out
}
