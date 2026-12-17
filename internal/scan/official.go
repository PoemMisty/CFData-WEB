package scan

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/model"
	"github.com/PoemMisty/CFData-WEB/internal/netx"
	"github.com/PoemMisty/CFData-WEB/internal/pool"
)

// 扫描失败分类。取值与 legacy 的失败类别保持一致，便于迁移对照。
const (
	// failureDelayExceeded 表示延迟超过阈值。
	failureDelayExceeded = "delay_exceeded"
	// failureTCPConnectFailed 表示 TCP 连接失败。
	failureTCPConnectFailed = "tcp_connect_failed"
	// failureTraceBadStatus 表示 trace 返回非 2xx。
	failureTraceBadStatus = "trace_bad_status"
	// failureTraceRequestFailed 表示请求阶段的其他失败。
	failureTraceRequestFailed = "trace_request_failed"
	// failureTraceReadFailed 表示读取响应体失败。
	failureTraceReadFailed = "trace_read_failed"
	// failureTraceMissingColo 表示 trace 缺少 colo 字段。
	failureTraceMissingColo = "trace_missing_colo"
	// failureLatencyTestFailed 表示详细测试全部尝试失败。
	failureLatencyTestFailed = "latency_test_failed"
)

// LocationLookup 是数据中心位置查询抽象；*geo.Locations 满足该接口。
type LocationLookup interface {
	// Lookup 按 IATA 查询位置，第二个返回值表示是否命中。
	Lookup(iata string) (model.Location, bool)
}

// TraceProber 抽象 trace 抓取，便于注入假实现做确定性测试。
type TraceProber interface {
	// FetchTrace 抓取一次 trace；非 2xx 时允许同时返回结果与非 nil 错误。
	FetchTrace(ctx context.Context, opts netx.TraceOptions) (*netx.TraceResult, error)
}

// NetxTraceProber 是 TraceProber 的默认实现，直接调用 netx.FetchTrace。
type NetxTraceProber struct{}

// FetchTrace 调用 netx.FetchTrace。
func (NetxTraceProber) FetchTrace(ctx context.Context, opts netx.TraceOptions) (*netx.TraceResult, error) {
	return netx.FetchTrace(ctx, opts)
}

// OfficialOptions 是官方扫描参数。
type OfficialOptions struct {
	// IPType 是 IP 类型，只能为 4 或 6。
	IPType int
	// Threads 是并发数；<=0 视为 1。
	Threads int
	// Port 是被探测端口，取值 1..65535。
	Port int
	// Delay 是延迟阈值；0 表示不筛选。
	Delay time.Duration
	// ScanMode 是扫描方式（tcping/httping）；空视为 tcping。
	ScanMode string
	// Source 是 IP 段来源，必填。
	Source Source
	// Locations 是数据中心位置查询；nil 时 DC 字段留空。
	Locations LocationLookup
	// Dialer 是统一注入的拨号器，必填（支持自定义 DNS）。
	Dialer *netx.Dialer
	// Prober 是 trace 抓取实现；nil 时使用 NetxTraceProber{}。
	Prober TraceProber
	// Rand 是抽样随机源；nil 时使用固定默认种子。
	Rand *rand.Rand
	// OnProgress 是进度回调（done/total），由 pool 串行化。
	//
	// 与 OnResult、OnFailure 分属不同锁或执行路径，彼此可能并发；实现需自行同步、
	// 快速返回，禁止在回调中反向调用扫描 API。
	OnProgress func(done, total int)
	// OnResult 是命中结果回调，按完成顺序回调；在收集器互斥锁内串行调用。
	//
	// 与 OnFailure 互斥（同一收集器锁）、与 OnProgress 可能并发；实现需自行同步、快速返回，禁止反向调用
	// 扫描 API（避免死锁/背压）。
	OnResult func(model.ScanResult)
	// OnFailure 是可选的失败回调，在收集器互斥锁内串行调用。
	//
	// 与 OnResult 互斥（同一收集器锁）、与 OnProgress 可能并发；实现需自行同步、快速返回，禁止反向调用
	// 扫描 API。
	OnFailure func(ip, reason, detail string)
}

// RunOfficial 执行官方扫描。
//
// 流程：Source.Load → ParseIPList → 按 IPType 抽样 → pool.Run 并发探测 →
// 按 TCPDuration 升序排序 → 聚合数据中心。返回排序后的命中结果与按最小延迟
// 升序的 DC 汇总；无命中返回空切片与 nil；ctx 取消时返回已收集结果与 ctx.Err()。
// 失败分类通过 OnFailure 上报，不返回错误。
func RunOfficial(ctx context.Context, opts OfficialOptions) ([]model.ScanResult, []model.DataCenterInfo, error) {
	if err := validateOfficialOptions(opts); err != nil {
		return nil, nil, err
	}
	content, err := opts.Source.Load(ctx)
	if err != nil {
		return nil, nil, err
	}
	cidrs, _, err := ParseIPList(content)
	if err != nil {
		return nil, nil, err
	}
	ips := sampleByType(opts.IPType, cidrs, opts.Rand)
	if len(ips) == 0 {
		return []model.ScanResult{}, []model.DataCenterInfo{}, nil
	}

	prober := opts.Prober
	if prober == nil {
		prober = NetxTraceProber{}
	}
	scanMode := opts.ScanMode
	if scanMode == "" {
		scanMode = model.ScanModeTCPing
	}
	threads := opts.Threads
	if threads <= 0 {
		threads = 1
	}
	collect := newOfficialCollector(opts)
	err = pool.Run(ctx, len(ips), threads, opts.OnProgress, func(ctx context.Context, idx int) {
		if ctx.Err() != nil {
			return
		}
		res, reason, detail := scanOfficialOne(ctx, opts, prober, scanMode, ips[idx])
		if reason != "" {
			// 取消导致的在途失败不再上报，避免把取消噪声当作真实失败。
			if ctx.Err() == nil {
				collect.failure(ips[idx], reason, detail)
			}
			return
		}
		collect.add(res)
	})
	results := collect.snapshot()
	sortScanResults(results)
	return results, aggregateDataCenters(results), err
}

// validateOfficialOptions 校验必填项与取值范围。
func validateOfficialOptions(opts OfficialOptions) error {
	if opts.IPType != 4 && opts.IPType != 6 {
		return fmt.Errorf("scan: 官方扫描 IPType 必须为 4 或 6，实际 %d", opts.IPType)
	}
	if opts.Port < 1 || opts.Port > 65535 {
		return fmt.Errorf("scan: 官方扫描端口非法: %d", opts.Port)
	}
	if opts.Source == nil {
		return errors.New("scan: 官方扫描必须提供 Source")
	}
	if opts.Dialer == nil {
		return errors.New("scan: 官方扫描必须提供 Dialer")
	}
	return nil
}

// sampleByType 按 IP 类型选择 v4/v6 抽样。
func sampleByType(ipType int, cidrs []string, rng *rand.Rand) []string {
	if ipType == 6 {
		return SampleIPv6(cidrs, rng)
	}
	return SampleIPv4(cidrs, rng)
}

// scanOfficialOne 探测单个 IP，返回结果或失败分类。
//
// tcping 用 DialLatency 判延迟；httping 先用 DialLatency 预检连接耗时、再用
// Latency(TTFB) 判定（与 legacy 的双预检对齐），阈值按 LatencyMultiplier 折算。
// colo 缺失判失败；位置未命中只留空字段。
func scanOfficialOne(ctx context.Context, opts OfficialOptions, prober TraceProber, scanMode, ip string) (model.ScanResult, string, string) {
	tr, err := prober.FetchTrace(ctx, netx.TraceOptions{
		IP:      ip,
		Port:    opts.Port,
		Timeout: model.DefaultTimeout,
		Dialer:  opts.Dialer,
	})
	if err != nil {
		reason, detail := classifyTraceFailure(err, tr)
		return model.ScanResult{}, reason, detail
	}
	if tr == nil {
		// 防御注入实现返回 (nil, nil)；正常 netx.FetchTrace 不会出现。
		return model.ScanResult{}, failureTraceRequestFailed, "trace 结果为空"
	}
	isHTTPing := scanMode == model.ScanModeHTTPing
	latency := tr.DialLatency
	if isHTTPing {
		latency = tr.Latency
	}
	if opts.Delay > 0 {
		limit := opts.Delay
		if isHTTPing {
			limit = time.Duration(float64(opts.Delay) * model.LatencyMultiplier(model.ScanModeHTTPing, netx.IsTLSPort(opts.Port)))
			// legacy 对齐：httping 先判连接耗时，再判 TTFB，任一超阈值即失败。
			if tr.DialLatency > limit {
				return model.ScanResult{}, failureDelayExceeded,
					fmt.Sprintf("connect=%dms, limit=%dms", tr.DialLatency.Milliseconds(), limit.Milliseconds())
			}
			if tr.Latency > limit {
				return model.ScanResult{}, failureDelayExceeded,
					fmt.Sprintf("ttfb=%dms, limit=%dms", tr.Latency.Milliseconds(), limit.Milliseconds())
			}
		} else if tr.DialLatency > limit {
			return model.ScanResult{}, failureDelayExceeded,
				fmt.Sprintf("connect=%dms, limit=%dms", tr.DialLatency.Milliseconds(), limit.Milliseconds())
		}
	}
	colo := strings.TrimSpace(tr.Trace["colo"])
	if colo == "" {
		return model.ScanResult{}, failureTraceMissingColo, strings.TrimSpace(tr.Body)
	}
	res := model.ScanResult{
		IP:          ip,
		Port:        opts.Port,
		DataCenter:  colo,
		TCPDuration: latency,
		LatencyStr:  fmt.Sprintf("%dms", latency.Milliseconds()),
	}
	if opts.Locations != nil {
		if loc, ok := opts.Locations.Lookup(colo); ok {
			res.DCCountry = loc.Cca2
			res.Region = loc.Region
			res.City = loc.City
		}
	}
	return res, "", ""
}

// classifyTraceFailure 把 FetchTrace 错误归类为失败原因与详情。
//
// 优先级：非 2xx（结果非 nil）→ trace_bad_status；读取体失败 → trace_read_failed；
// 拨号失败 → tcp_connect_failed；其余无法区分时归 trace_request_failed。
func classifyTraceFailure(err error, tr *netx.TraceResult) (string, string) {
	detail := err.Error()
	if tr != nil && (tr.StatusCode < 200 || tr.StatusCode >= 300) {
		return failureTraceBadStatus, detail
	}
	if strings.Contains(detail, "读取响应失败") {
		return failureTraceReadFailed, detail
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		return failureTCPConnectFailed, detail
	}
	lower := strings.ToLower(detail)
	if strings.Contains(lower, "connection refused") || strings.Contains(lower, "dial tcp") ||
		strings.Contains(lower, "no such host") {
		return failureTCPConnectFailed, detail
	}
	return failureTraceRequestFailed, detail
}

// officialCollector 串行收集官方扫描结果并回调。
//
// 回调在互斥锁内执行以确保同一时刻只有一个回调，调用方实现应避免反向阻塞。
type officialCollector struct {
	mu        sync.Mutex
	results   []model.ScanResult
	onResult  func(model.ScanResult)
	onFailure func(ip, reason, detail string)
}

// newOfficialCollector 基于参数构造收集器。
func newOfficialCollector(opts OfficialOptions) *officialCollector {
	return &officialCollector{onResult: opts.OnResult, onFailure: opts.OnFailure}
}

// add 追加命中结果并回调 OnResult。
func (c *officialCollector) add(res model.ScanResult) {
	c.mu.Lock()
	c.results = append(c.results, res)
	if c.onResult != nil {
		c.onResult(res)
	}
	c.mu.Unlock()
}

// failure 上报失败（可选回调）。
func (c *officialCollector) failure(ip, reason, detail string) {
	c.mu.Lock()
	if c.onFailure != nil {
		c.onFailure(ip, reason, detail)
	}
	c.mu.Unlock()
}

// snapshot 返回结果副本（非 nil）。
func (c *officialCollector) snapshot() []model.ScanResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]model.ScanResult, len(c.results))
	copy(out, c.results)
	return out
}

// sortScanResults 按 TCPDuration 升序排序，同延迟按 IP 升序保证稳定。
func sortScanResults(results []model.ScanResult) {
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].TCPDuration != results[j].TCPDuration {
			return results[i].TCPDuration < results[j].TCPDuration
		}
		return results[i].IP < results[j].IP
	})
}

// aggregateDataCenters 聚合数据中心统计，返回按 MinLatency 升序（同值按 DC 名）
// 的列表；无结果时返回空切片。
func aggregateDataCenters(results []model.ScanResult) []model.DataCenterInfo {
	if len(results) == 0 {
		return []model.DataCenterInfo{}
	}
	byDC := make(map[string]*model.DataCenterInfo, len(results))
	for _, res := range results {
		info, ok := byDC[res.DataCenter]
		if !ok {
			info = &model.DataCenterInfo{
				DataCenter: res.DataCenter,
				DCCountry:  res.DCCountry,
				City:       res.City,
				MinLatency: math.MaxInt,
			}
			byDC[res.DataCenter] = info
		}
		info.IPCount++
		if ms := int(res.TCPDuration.Milliseconds()); ms < info.MinLatency {
			info.MinLatency = ms
		}
	}
	out := make([]model.DataCenterInfo, 0, len(byDC))
	for _, info := range byDC {
		out = append(out, *info)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].MinLatency != out[j].MinLatency {
			return out[i].MinLatency < out[j].MinLatency
		}
		return out[i].DataCenter < out[j].DataCenter
	})
	return out
}
