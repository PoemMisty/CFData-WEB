package scan

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/model"
	"github.com/PoemMisty/CFData-WEB/internal/netx"
	"github.com/PoemMisty/CFData-WEB/internal/pool"
)

// detailedTCPAttempts / detailedHTTPAttempts 是详细测试每个 IP 的尝试次数。
const (
	detailedTCPAttempts  = 10
	detailedHTTPAttempts = 3
)

// DetailedOptions 是详细延迟测试参数。
type DetailedOptions struct {
	// Candidates 是候选结果，通常来自 RunOfficial。
	Candidates []model.ScanResult
	// DC 是数据中心过滤条件；空表示全部。
	DC string
	// Threads 是并发数；<=0 视为 50（与 legacy 一致）。
	Threads int
	// Port 是被测试端口，取值 1..65535。
	Port int
	// Delay 是延迟阈值；0 表示不筛选。
	Delay time.Duration
	// ScanMode 是扫描方式（tcping/httping）；空视为 tcping。
	ScanMode string
	// Dialer 是统一注入的拨号器，必填。
	Dialer *netx.Dialer
	// Prober 是 httping 使用的 trace 抓取实现；nil 使用 NetxTraceProber{}。
	Prober TraceProber
	// OnProgress 是进度回调（done/total），由 pool 串行化。
	//
	// 与 OnResult、OnFailure 分属不同锁或执行路径，彼此可能并发；实现需自行同步、
	// 快速返回，禁止在回调中反向调用扫描 API。
	OnProgress func(done, total int)
	// OnResult 是成功结果回调，按完成顺序回调；在收集器互斥锁内串行调用。
	//
	// 与 OnFailure 互斥（同一收集器锁）、与 OnProgress 可能并发；实现需自行同步、快速返回，禁止反向调用
	// 扫描 API（避免死锁/背压）。
	OnResult func(model.TestResult)
	// OnFailure 是可选的失败回调，在收集器互斥锁内串行调用。
	//
	// 与 OnResult 互斥（同一收集器锁）、与 OnProgress 可能并发；实现需自行同步、快速返回，禁止反向调用
	// 扫描 API。
	OnFailure func(ip, reason, detail string)

	// tcpPing 仅用于同包测试注入替代 netx.TCPing；nil 时使用默认实现。
	// 未导出，不影响外部 API。
	tcpPing func(context.Context, netx.ProbeOptions) (time.Duration, error)
}

// RunDetailedTest 对候选 IP 做多次延迟测试。
//
// 先按 DC 过滤并以 IP 折叠重复（保留首个，回填其 DC/Region/City），再并发测试。
// tcping 每 IP 尝试 10 次、httping 尝试 3 次；统计 min/max/avg 与丢包率，按
// LossRate→MinLatency→MaxLatency→AvgLatency（四舍五入到 ms）→IP 排序。取消时
// 返回已收集结果与 ctx.Err()；无候选返回空切片与 nil。
func RunDetailedTest(ctx context.Context, opts DetailedOptions) ([]model.TestResult, error) {
	if opts.Port < 1 || opts.Port > 65535 {
		return nil, fmt.Errorf("scan: 详细测试端口非法: %d", opts.Port)
	}
	if opts.Dialer == nil {
		return nil, errors.New("scan: 详细测试必须提供 Dialer")
	}
	candidates := foldCandidates(opts.Candidates, opts.DC)
	if len(candidates) == 0 {
		return []model.TestResult{}, nil
	}
	threads := opts.Threads
	if threads <= 0 {
		threads = 50
	}
	prober := opts.Prober
	if prober == nil {
		prober = NetxTraceProber{}
	}
	ping := opts.tcpPing
	if ping == nil {
		ping = netx.TCPing
	}
	collect := newDetailedCollector(opts)
	err := pool.Run(ctx, len(candidates), threads, opts.OnProgress, func(ctx context.Context, idx int) {
		if ctx.Err() != nil {
			return
		}
		res, reason, detail, ok := testOne(ctx, opts, prober, ping, candidates[idx])
		if ok {
			collect.add(res)
			return
		}
		if reason != "" && ctx.Err() == nil {
			collect.failure(candidates[idx].IP, reason, detail)
		}
	})
	results := collect.snapshot()
	sortTestResults(results)
	return results, err
}

// foldCandidates 按 DC 过滤并以 IP 折叠重复（保留首个出现者）。
//
// DC 过滤为 trim + 大小写不敏感，与 RunNSB 的 TargetDC 语义一致；过滤条件
// trim 后为空表示不限制（即 DetailedOptions.DC 空表示全部）。折叠去重按 IP
// 进行，与 DC 过滤互不影响，保留排序后的首个候选（含其 DC/Region/City）。
func foldCandidates(cands []model.ScanResult, dc string) []model.ScanResult {
	target := strings.TrimSpace(dc)
	seen := make(map[string]struct{}, len(cands))
	out := make([]model.ScanResult, 0, len(cands))
	for _, cand := range cands {
		if target != "" && !strings.EqualFold(strings.TrimSpace(cand.DataCenter), target) {
			continue
		}
		if _, dup := seen[cand.IP]; dup {
			continue
		}
		seen[cand.IP] = struct{}{}
		out = append(out, cand)
	}
	return out
}

// testOne 按扫描方式执行单个候选的详细测试。
// 返回值 ok=false 且 reason="" 表示因取消而跳过；reason 非空表示真实失败。
func testOne(ctx context.Context, opts DetailedOptions, prober TraceProber, ping func(context.Context, netx.ProbeOptions) (time.Duration, error), cand model.ScanResult) (model.TestResult, string, string, bool) {
	if opts.ScanMode == model.ScanModeHTTPing {
		return testHTTPing(ctx, opts, prober, cand)
	}
	return testTCPing(ctx, opts, ping, cand)
}

// testTCPing 对单个 IP 做 10 次 TCPing 并统计。
func testTCPing(ctx context.Context, opts DetailedOptions, ping func(context.Context, netx.ProbeOptions) (time.Duration, error), cand model.ScanResult) (model.TestResult, string, string, bool) {
	timeout := model.DefaultTimeout
	if opts.Delay > 0 {
		timeout = opts.Delay
	}
	success, total, lastErr := 0, time.Duration(0), error(nil)
	minLat, maxLat := time.Duration(0), time.Duration(0)
	for i := 0; i < detailedTCPAttempts; i++ {
		if ctx.Err() != nil {
			return model.TestResult{}, "", "", false
		}
		lat, err := ping(ctx, netx.ProbeOptions{IP: cand.IP, Port: opts.Port, Timeout: timeout, Dialer: opts.Dialer})
		if err != nil {
			lastErr = err
			continue
		}
		if opts.Delay > 0 && lat > opts.Delay {
			lastErr = fmt.Errorf("latency %s 超过阈值 %s", lat, opts.Delay)
			continue
		}
		if success == 0 || lat < minLat {
			minLat = lat
		}
		if lat > maxLat {
			maxLat = lat
		}
		success++
		total += lat
	}
	if ctx.Err() != nil {
		return model.TestResult{}, "", "", false
	}
	if success == 0 {
		return model.TestResult{}, failureLatencyTestFailed, failureDetail(lastErr, detailedTCPAttempts), false
	}
	res := buildTestResult(cand, opts.Port, success, detailedTCPAttempts, minLat, maxLat, total/time.Duration(success))
	return res, "", "", true
}

// testHTTPing 对单个 IP 做 3 次 trace 请求并统计 TTFB。
func testHTTPing(ctx context.Context, opts DetailedOptions, prober TraceProber, cand model.ScanResult) (model.TestResult, string, string, bool) {
	limit, timeout := time.Duration(0), model.DefaultTimeout
	if opts.Delay > 0 {
		limit = time.Duration(float64(opts.Delay) * model.LatencyMultiplier(model.ScanModeHTTPing, netx.IsTLSPort(opts.Port)))
		timeout = limit + time.Second
	}
	success, total, lastErr := 0, time.Duration(0), error(nil)
	minLat, maxLat := time.Duration(0), time.Duration(0)
	for i := 0; i < detailedHTTPAttempts; i++ {
		if ctx.Err() != nil {
			return model.TestResult{}, "", "", false
		}
		tr, err := prober.FetchTrace(ctx, netx.TraceOptions{IP: cand.IP, Port: opts.Port, Timeout: timeout, Dialer: opts.Dialer})
		if err != nil {
			lastErr = err
			continue
		}
		if tr == nil {
			// 防御注入实现返回 (nil, nil)；正常 netx.FetchTrace 不会出现。
			lastErr = errors.New("trace 结果为空")
			continue
		}
		lat := tr.Latency
		if opts.Delay > 0 && lat > limit {
			lastErr = fmt.Errorf("ttfb %s 超过折算阈值 %s", lat, limit)
			continue
		}
		if success == 0 || lat < minLat {
			minLat = lat
		}
		if lat > maxLat {
			maxLat = lat
		}
		success++
		total += lat
	}
	if ctx.Err() != nil {
		return model.TestResult{}, "", "", false
	}
	if success == 0 {
		return model.TestResult{}, failureLatencyTestFailed, failureDetail(lastErr, detailedHTTPAttempts), false
	}
	res := buildTestResult(cand, opts.Port, success, detailedHTTPAttempts, minLat, maxLat, total/time.Duration(success))
	return res, "", "", true
}

// failureDetail 生成失败详情；无具体错误时给出尝试次数说明。
func failureDetail(err error, attempts int) string {
	if err != nil {
		return err.Error()
	}
	return fmt.Sprintf("全部 %d 次尝试失败", attempts)
}

// buildTestResult 由统计值构造 TestResult，回填候选的 DC/Region/City。
func buildTestResult(cand model.ScanResult, port, success, attempts int, minLat, maxLat, avgLat time.Duration) model.TestResult {
	return model.TestResult{
		IP:         cand.IP,
		Port:       port,
		DataCenter: cand.DataCenter,
		DCCountry:  cand.DCCountry,
		Region:     cand.Region,
		City:       cand.City,
		MinLatency: minLat,
		MaxLatency: maxLat,
		AvgLatency: avgLat,
		LossRate:   float64(attempts-success) / float64(attempts),
	}
}

// detailedCollector 串行收集详细测试结果并回调。
type detailedCollector struct {
	mu        sync.Mutex
	results   []model.TestResult
	onResult  func(model.TestResult)
	onFailure func(ip, reason, detail string)
}

// newDetailedCollector 基于参数构造收集器。
func newDetailedCollector(opts DetailedOptions) *detailedCollector {
	return &detailedCollector{onResult: opts.OnResult, onFailure: opts.OnFailure}
}

// add 追加成功结果并回调 OnResult。
func (c *detailedCollector) add(res model.TestResult) {
	c.mu.Lock()
	c.results = append(c.results, res)
	if c.onResult != nil {
		c.onResult(res)
	}
	c.mu.Unlock()
}

// failure 上报失败（可选回调）。
func (c *detailedCollector) failure(ip, reason, detail string) {
	c.mu.Lock()
	if c.onFailure != nil {
		c.onFailure(ip, reason, detail)
	}
	c.mu.Unlock()
}

// snapshot 返回结果副本（非 nil）。
func (c *detailedCollector) snapshot() []model.TestResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]model.TestResult, len(c.results))
	copy(out, c.results)
	return out
}

// sortTestResults 按 LossRate→MinLatency→MaxLatency→AvgLatency（四舍五入到
// ms）→IP 排序；延迟比较使用四舍五入后的毫秒值。
func sortTestResults(results []model.TestResult) {
	sort.SliceStable(results, func(i, j int) bool {
		a, b := results[i], results[j]
		if a.LossRate != b.LossRate {
			return a.LossRate < b.LossRate
		}
		if am, bm := roundMS(a.MinLatency), roundMS(b.MinLatency); am != bm {
			return am < bm
		}
		if am, bm := roundMS(a.MaxLatency), roundMS(b.MaxLatency); am != bm {
			return am < bm
		}
		if am, bm := roundMS(a.AvgLatency), roundMS(b.AvgLatency); am != bm {
			return am < bm
		}
		return a.IP < b.IP
	})
}

// roundMS 把时长四舍五入到毫秒。
func roundMS(d time.Duration) int64 {
	return int64(math.Round(float64(d) / float64(time.Millisecond)))
}
