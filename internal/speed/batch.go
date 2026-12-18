package speed

import (
	"context"
	"crypto/tls"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/netx"
	"github.com/PoemMisty/CFData-WEB/internal/pool"
)

// SpeedStatus 的返回值常量，对齐 legacy getNSBSpeedStatus。
const (
	// speedStatusUntested 表示尚未测速。
	speedStatusUntested = "untested"
	// speedStatusQualified 表示已测速且达到阈值。
	speedStatusQualified = "qualified"
	// speedStatusUnqualified 表示已测速但未达阈值或文本不可解析。
	speedStatusUnqualified = "unqualified"
)

// defaultMinMB 是批量测速的默认合格阈值（MB/s）。
const defaultMinMB = 0.1

// Item 是批量测速的单个目标。
type Item struct {
	// IP 是目标 IP。
	IP string
	// Port 是目标端口。
	Port int
	// TLS 是可选的逐目标 TLS 覆盖；非 nil 时优先于 BatchOptions.EnableTLS，
	// 用于官方批量按每个目标自身端口判定 fallback scheme。nil 表示沿用批量开关。
	TLS *bool
}

// BatchOptions 是批量测速参数。
type BatchOptions struct {
	// Items 是待测目标列表。
	Items []Item
	// URL 是测速地址；可传 auto/空（入口会经 Selector 或 ResolveURL 回退到内置源
	// OKLURL），其余原样解析后传给单点测速。
	URL string
	// EnableTLS 是 URL 无 scheme 时的 fallback scheme（true=https）；单个 Item 的
	// TLS 非 nil 时以 Item.TLS 为准。
	EnableTLS bool
	// Threads 是并发数；<=0 视为 1。
	Threads int
	// MinMB 是合格阈值（MB/s）；<=0 视为 0.1。
	MinMB float64
	// Limit 是合格目标上限；<=0 时直接返回未执行的结果（不测速）。
	Limit int
	// Pause 仅在 Threads<=1 时、每次完成后暂停；ctx 取消会提前结束暂停。
	Pause time.Duration
	// MaxConsecutiveRateLimited >0 时，连续 N 次触发速率限制即停止派发。
	MaxConsecutiveRateLimited int
	// Dialer 是可选的拨号器。
	Dialer *netx.Dialer
	// TLSConfig 是可选的 TLS 配置。
	TLSConfig *tls.Config
	// Window 是读取窗口；<=0 使用默认 10s。
	Window time.Duration
	// Timeout 是单次测速超时；<=0 使用 Window+5s。
	Timeout time.Duration
	// MaxBytes 是读取字节上限；==0 使用默认 200MiB，负数不限。
	MaxBytes int64
	// OnProgress 是进度回调（done 为已尝试数，qualified 为合格数）。
	//
	// 在收集器锁内串行调用，须快速返回，禁止在回调中反向调用 RunBatch。
	OnProgress func(done, qualified int)
	// OnResult 是单条结果回调，按完成顺序在收集器锁内串行调用。
	//
	// 与 OnProgress 同锁串行；实现须快速返回，禁止反向调用 RunBatch。
	OnResult func(m Measurement)
	// measure 仅用于同包测试注入；nil 时使用 Measure。
	measure func(ctx context.Context, opts Options) (Measurement, error)
}

// BatchResult 是批量测速结果。
type BatchResult struct {
	// Measurements 长度恒等于 len(Items)，按输入索引对齐；未测速项 Tested=false。
	Measurements []Measurement
	// Qualified 是合格目标数，严格不超过 Limit。
	Qualified int
	// RateLimited 表示是否因连续速率限制而提前停止派发。
	RateLimited bool
}

// RunBatch 并发测速，使用 pool.RunLimited 实现“合格数达上限即停止派发”。
//
// 限流语义：任务的“接受”返回值即“是否合格”，已接受+执行中不超过 Limit，等价于
// legacy 的 qualified+inFlight<limit，因此已接受（合格）数严格不超过 Limit。
//
// 返回约定：
//   - 空 Items 或 Limit<=0：不执行测速，返回按输入预置的未测速结果与 nil；
//   - 父 ctx 取消：返回已完成的 Measurements 与父 ctx.Err()；
//   - 连续限速触发内部停止：返回 nil error、RateLimited=true（父 ctx 未取消时）；
//   - 其余情况（含 pool 捕获的任务 panic）：返回 runErr，不吞错。
//
// URL 入口先经 ResolveURL（空/auto/自动选择→OKLURL）再传给单点测速。测量结果
// 长度恒等于 len(Items)，未测速项 Tested=false。所有 worker 由 pool 管理并 recover
// panic，本函数不另建 worker、无全局状态。
func RunBatch(ctx context.Context, opts BatchOptions) (BatchResult, error) {
	measurements := presetMeasurements(opts.Items)
	result := BatchResult{Measurements: measurements}
	if len(opts.Items) == 0 || opts.Limit <= 0 {
		return result, nil
	}
	threads := opts.Threads
	if threads <= 0 {
		threads = 1
	}
	minMB := opts.MinMB
	if minMB <= 0 {
		minMB = defaultMinMB
	}
	measure := opts.measure
	if measure == nil {
		measure = Measure
	}
	resolvedURL := ResolveURL(opts.URL)

	childCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		mu                     sync.Mutex
		qualified              int
		completed              int
		consecutiveRateLimited int
		rateLimited            bool
	)
	task := func(taskCtx context.Context, idx int) bool {
		item := opts.Items[idx]
		m, err := measure(taskCtx, measureOptions(opts, item, resolvedURL))
		m.Index = idx
		m.IP = item.IP
		m.Port = item.Port
		finalizeMeasurement(&m, err, taskCtx, minMB)

		mu.Lock()
		measurements[idx] = m
		stop := recordOutcome(&m, opts.MaxConsecutiveRateLimited, &completed, &qualified,
			&consecutiveRateLimited, &rateLimited)
		if opts.OnProgress != nil {
			opts.OnProgress(completed, qualified)
		}
		if opts.OnResult != nil {
			opts.OnResult(m)
		}
		mu.Unlock()

		if stop {
			cancel()
		}
		if opts.Pause > 0 && threads <= 1 {
			pauseOrCancel(taskCtx, opts.Pause)
		}
		return m.Qualified
	}

	runErr := pool.RunLimited(childCtx, len(opts.Items), threads, opts.Limit, nil, task)
	result.Qualified = qualified
	result.RateLimited = rateLimited
	if ctxErr := ctx.Err(); ctxErr != nil {
		return result, ctxErr
	}
	if rateLimited {
		return result, nil
	}
	return result, runErr
}

// SpeedStatus 对齐 legacy getNSBSpeedStatus。
//
// 空/“-”/“未测速”→ untested；文本含 "MB/s" 且解析出的数值 >= minMB → qualified；
// 其余（不含单位、解析失败、低于阈值）→ unqualified。minMB 由调用方保证 >0。
func SpeedStatus(text string, minMB float64) string {
	value := strings.TrimSpace(text)
	if value == "" || value == "-" || value == "未测速" {
		return speedStatusUntested
	}
	if strings.Contains(value, "MB/s") {
		number := strings.TrimSpace(strings.TrimSuffix(value, "MB/s"))
		if rate, err := strconv.ParseFloat(number, 64); err == nil && rate >= minMB {
			return speedStatusQualified
		}
	}
	return speedStatusUnqualified
}

// presetMeasurements 按输入预置未测速结果，保持索引/IP/Port 对齐。
func presetMeasurements(items []Item) []Measurement {
	measurements := make([]Measurement, len(items))
	for i, item := range items {
		measurements[i] = Measurement{Index: i, IP: item.IP, Port: item.Port}
	}
	return measurements
}

// measureOptions 把批量参数转换为单次测速参数。
//
// fallback scheme 优先取 item.TLS（非 nil），否则沿用 opts.EnableTLS，使官方批量
// 能按各目标端口逐项决定 TLS。
func measureOptions(opts BatchOptions, item Item, resolvedURL string) Options {
	enableTLS := opts.EnableTLS
	if item.TLS != nil {
		enableTLS = *item.TLS
	}
	return Options{
		IP:        item.IP,
		Port:      item.Port,
		URL:       resolvedURL,
		EnableTLS: enableTLS,
		Dialer:    opts.Dialer,
		TLSConfig: opts.TLSConfig,
		Window:    opts.Window,
		Timeout:   opts.Timeout,
		MaxBytes:  opts.MaxBytes,
	}
}

// finalizeMeasurement 根据 measure 返回的 error 归一化测量结果的状态字段。
//
// err!=nil 视为未完成（取消或注入错误）：Tested=false，并补齐 Failure；
// err==nil 视为已尝试：Tested=true，合格性由 Failure 是否为空与 MBps 阈值决定。
func finalizeMeasurement(m *Measurement, err error, ctx context.Context, minMB float64) {
	if err != nil {
		m.Tested = false
		m.Qualified = false
		if m.Failure == nil {
			m.Failure = &Failure{Reason: ReasonConnect, Detail: err.Error()}
			if ctx.Err() != nil {
				m.Failure = &Failure{Reason: ReasonCanceled, Detail: "测速任务已终止"}
			}
		}
		if m.Failure.Reason == ReasonCanceled {
			// 取消项按未测速处理：Text 留空，对齐 legacy NSB 不写入被取消项。
			m.Text = ""
		} else {
			m.Text = m.Failure.Text()
		}
		return
	}
	m.Tested = true
	m.Qualified = m.Failure == nil && m.MBps >= minMB
	if m.Failure != nil {
		m.Text = m.Failure.Text()
	} else if m.Text == "" {
		m.Text = fmt.Sprintf("%.2fMB/s", m.MBps)
	}
}

// recordOutcome 在锁内更新完成/合格/连续限速统计，返回是否应停止派发。
//
// 连续限速只按完成顺序统计；达到阈值且此前未触发时返回 true（调用方据此取消
// 内部 child ctx）。返回值仅在首次触发时为 true，避免重复取消。
func recordOutcome(m *Measurement, threshold int, completed, qualified, consecutive *int, rateLimited *bool) bool {
	*completed++
	if m.Qualified {
		*qualified++
	}
	stop := false
	if m.Failure != nil && m.Failure.Reason == ReasonRateLimited {
		*consecutive++
		if threshold > 0 && *consecutive >= threshold && !*rateLimited {
			*rateLimited = true
			stop = true
		}
	} else {
		*consecutive = 0
	}
	return stop
}

// pauseOrCancel 在 ctx 取消时提前结束暂停。
func pauseOrCancel(ctx context.Context, d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}
