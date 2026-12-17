package pool

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// updatePeak 原子地把 peak 更新为不小于 cur 的值。
func updatePeak(peak *int64, cur int64) {
	for {
		p := atomic.LoadInt64(peak)
		if cur <= p || atomic.CompareAndSwapInt64(peak, p, cur) {
			return
		}
	}
}

// TestRunConcurrencyLimit 验证并行数不超过 concurrency 且能真正达到该上限。
func TestRunConcurrencyLimit(t *testing.T) {
	const total = 64
	const concurrency = 4
	var running, peak int64
	task := func(context.Context, int) {
		cur := atomic.AddInt64(&running, 1)
		updatePeak(&peak, cur)
		// 稍作停留，确保多个 worker 能同时处于执行状态。
		time.Sleep(2 * time.Millisecond)
		atomic.AddInt64(&running, -1)
	}
	if err := Run(context.Background(), total, concurrency, nil, task); err != nil {
		t.Fatalf("Run 失败: %v", err)
	}
	if peak > concurrency {
		t.Fatalf("峰值并发 = %d, want <= %d", peak, concurrency)
	}
	if peak < concurrency {
		t.Fatalf("峰值并发 = %d, 未达到上限 %d", peak, concurrency)
	}
}

// TestRunAllExecutedAndProgress 验证全部任务执行且进度最终值为 total。
func TestRunAllExecutedAndProgress(t *testing.T) {
	const total = 100
	var executed atomic.Int64
	var mu sync.Mutex
	var last, calls int
	progress := func(done, total int) {
		mu.Lock()
		last = done
		calls++
		mu.Unlock()
	}
	if err := Run(context.Background(), total, 8, progress, func(context.Context, int) {
		executed.Add(1)
	}); err != nil {
		t.Fatalf("Run 失败: %v", err)
	}
	if got := executed.Load(); got != total {
		t.Fatalf("执行数 = %d, want %d", got, total)
	}
	mu.Lock()
	defer mu.Unlock()
	if last != total {
		t.Fatalf("进度最终值 = %d, want %d", last, total)
	}
	if calls != total {
		t.Fatalf("进度回调次数 = %d, want %d", calls, total)
	}
}

// TestRunConcurrencyZeroTreatedAsOne 验证 concurrency<=0 视为 1。
func TestRunConcurrencyZeroTreatedAsOne(t *testing.T) {
	var running, peak int64
	task := func(context.Context, int) {
		cur := atomic.AddInt64(&running, 1)
		updatePeak(&peak, cur)
		time.Sleep(time.Millisecond)
		atomic.AddInt64(&running, -1)
	}
	if err := Run(context.Background(), 8, 0, nil, task); err != nil {
		t.Fatalf("Run 失败: %v", err)
	}
	if peak > 1 {
		t.Fatalf("峰值并发 = %d, want <= 1", peak)
	}
}

// TestRunCancel 验证取消后返回 context.Canceled 且不再执行任务。
func TestRunCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := Run(ctx, 100, 4, nil, func(context.Context, int) {
		t.Error("ctx 已取消，不应执行任务")
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("错误 = %v, want context.Canceled", err)
	}
}

// TestRunConcurrencyExceedsTotal 验证 concurrency 大于 total 时按 total 收敛且全部执行。
func TestRunConcurrencyExceedsTotal(t *testing.T) {
	const total = 2
	var executed atomic.Int64
	if err := Run(context.Background(), total, 8, nil, func(context.Context, int) {
		executed.Add(1)
	}); err != nil {
		t.Fatalf("Run 失败: %v", err)
	}
	if got := executed.Load(); got != total {
		t.Fatalf("执行数 = %d, want %d", got, total)
	}
}

// TestRunPanicRecovered 验证单任务 panic 被恢复、其它任务仍执行并返回错误。
func TestRunPanicRecovered(t *testing.T) {
	const total = 10
	ran := make([]atomic.Bool, total)
	err := Run(context.Background(), total, 4, nil, func(_ context.Context, idx int) {
		ran[idx].Store(true)
		if idx == 3 {
			panic("boom")
		}
	})
	if err == nil {
		t.Fatal("任务 panic 应返回错误")
	}
	if !strings.Contains(err.Error(), "panic") {
		t.Fatalf("错误应含 panic 语义，实际: %v", err)
	}
	for i := range ran {
		if !ran[i].Load() {
			t.Fatalf("任务 %d 未执行", i)
		}
	}
}

// TestRunLimitedStrict 验证全部接受时执行数严格等于 limit，不超上限。
func TestRunLimitedStrict(t *testing.T) {
	const total = 100
	const limit = 10
	var executed atomic.Int64
	err := RunLimited(context.Background(), total, 8, limit, nil, func(context.Context, int) bool {
		executed.Add(1)
		return true
	})
	if err != nil {
		t.Fatalf("RunLimited 失败: %v", err)
	}
	if got := executed.Load(); got != limit {
		t.Fatalf("执行数 = %d, want %d（达到上限后不应再执行）", got, limit)
	}
}

// TestRunLimitedMixedResults 验证混合接受/拒绝时接受数严格不超过 limit。
func TestRunLimitedMixedResults(t *testing.T) {
	const total = 100
	const limit = 10
	var executed, acceptedCount atomic.Int64
	err := RunLimited(context.Background(), total, 8, limit, nil, func(_ context.Context, idx int) bool {
		executed.Add(1)
		// 偶数接受、奇数拒绝：拒绝会归还名额，允许继续执行。
		if idx%2 == 0 {
			acceptedCount.Add(1)
			return true
		}
		return false
	})
	if err != nil {
		t.Fatalf("RunLimited 失败: %v", err)
	}
	if got := acceptedCount.Load(); got != limit {
		t.Fatalf("接受数 = %d, want %d", got, limit)
	}
	if got := acceptedCount.Load(); got > limit {
		t.Fatalf("接受数 = %d 超过 limit %d", got, limit)
	}
	if executed.Load() < limit {
		t.Fatalf("执行数 = %d, want >= limit %d", executed.Load(), limit)
	}
}

// TestRunLimitedUnlimited 验证 limit<=0 时不限制接受数。
func TestRunLimitedUnlimited(t *testing.T) {
	const total = 20
	var acceptedCount atomic.Int64
	err := RunLimited(context.Background(), total, 4, 0, nil, func(context.Context, int) bool {
		acceptedCount.Add(1)
		return true
	})
	if err != nil {
		t.Fatalf("RunLimited 失败: %v", err)
	}
	if got := acceptedCount.Load(); got != total {
		t.Fatalf("接受数 = %d, want %d", got, total)
	}
}

// TestRunLimitedCancel 验证取消后返回 context.Canceled。
func TestRunLimitedCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := RunLimited(ctx, 100, 4, 10, nil, func(context.Context, int) bool {
		t.Error("ctx 已取消，不应执行任务")
		return false
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("错误 = %v, want context.Canceled", err)
	}
}

// TestRunNilProgressAndZeroTotal 验证 nil 进度与 total<=0 的安全行为。
func TestRunNilProgressAndZeroTotal(t *testing.T) {
	if err := Run(context.Background(), 0, 4, nil, func(context.Context, int) {
		t.Error("total=0 不应执行任务")
	}); err != nil {
		t.Fatalf("total=0 应返回 nil，实际 %v", err)
	}
	if err := Run(context.Background(), -1, 4, nil, func(context.Context, int) {
		t.Error("total<0 不应执行任务")
	}); err != nil {
		t.Fatalf("total<0 应返回 nil，实际 %v", err)
	}
	if err := Run(context.Background(), 5, 2, nil, func(context.Context, int) {}); err != nil {
		t.Fatalf("nil progress 应安全，实际 %v", err)
	}
}

// waitGoroutines 在超时前轮询，直到 goroutine 数不超过 max。
//
// 用于吸收 GC/运行时后台 goroutine 的短暂波动；真正泄漏时数量会远超容差。
func waitGoroutines(t *testing.T, max int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if n := runtime.NumGoroutine(); n <= max {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("goroutine 数 = %d, want <= %d（疑似 worker 泄漏）", runtime.NumGoroutine(), max)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestRunLimitedPanicReleasesToken 验证任务 panic 后名额被归还，后续仍能接受至 limit。
func TestRunLimitedPanicReleasesToken(t *testing.T) {
	const total = 20
	const limit = 5
	var panicked atomic.Bool
	var accepted atomic.Int64
	err := RunLimited(context.Background(), total, 4, limit, nil, func(context.Context, int) bool {
		// 仅第一个执行的任务 panic，其余正常接受。
		if panicked.CompareAndSwap(false, true) {
			panic("boom")
		}
		accepted.Add(1)
		return true
	})
	if err == nil || !strings.Contains(err.Error(), "panic") {
		t.Fatalf("应返回 panic 错误，实际 %v", err)
	}
	if got := accepted.Load(); got != limit {
		t.Fatalf("panic 归还名额后应仍能接受 %d 个，实际 %d", limit, got)
	}
}

// TestRunNoGoroutineLeak 验证多次 Run 后固定 worker 全部退出、无 goroutine 泄漏。
func TestRunNoGoroutineLeak(t *testing.T) {
	base := runtime.NumGoroutine()
	for i := 0; i < 30; i++ {
		if err := Run(context.Background(), 50, 8, nil, func(context.Context, int) {}); err != nil {
			t.Fatalf("第 %d 次 Run 失败: %v", i, err)
		}
	}
	// 容差 +5 吸收运行时短暂波动；真实泄漏会是 8*30 量级，远超容差。
	waitGoroutines(t, base+5)
}

// TestRunPanicPriorityOverCancel 验证取消与 panic 同时发生时返回 panic 错误。
func TestRunPanicPriorityOverCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	err := Run(ctx, 8, 2, nil, func(context.Context, int) {
		cancel()
		panic("boom")
	})
	if err == nil || !strings.Contains(err.Error(), "panic") {
		t.Fatalf("应返回 panic 错误，实际 %v", err)
	}
	if errors.Is(err, context.Canceled) {
		t.Fatalf("panic 应优先于 ctx.Err()，实际返回 %v", err)
	}
	if !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatal("ctx 应已取消")
	}
}

// TestRunLimitedProgress 验证 RunLimited 的进度回调：不限制时 done==total，
// 达到 limit 提前停止时 done 可能小于 total（未派发的 idx 不回调），但至少
// 处理 limit 个，且回调严格单调递增 1、不 panic。
func TestRunLimitedProgress(t *testing.T) {
	t.Run("不限制时 done==total", func(t *testing.T) {
		const total = 50
		var mu sync.Mutex
		var last, calls int
		monotonic := true
		progress := func(done, _ int) {
			mu.Lock()
			if done != last+1 {
				monotonic = false
			}
			last = done
			calls++
			mu.Unlock()
		}
		err := RunLimited(context.Background(), total, 4, 0, progress, func(context.Context, int) bool { return true })
		if err != nil {
			t.Fatalf("RunLimited 失败: %v", err)
		}
		mu.Lock()
		defer mu.Unlock()
		if !monotonic {
			t.Fatal("进度应严格单调递增 1")
		}
		if last != total {
			t.Fatalf("最终 done = %d, want %d（limit<=0 不限制）", last, total)
		}
		if calls != total {
			t.Fatalf("进度回调次数 = %d, want %d", calls, total)
		}
	})

	t.Run("limit 截断时 done<=total 且单调", func(t *testing.T) {
		const total = 100
		const limit = 10
		var mu sync.Mutex
		var last, calls int
		monotonic := true
		progress := func(done, _ int) {
			mu.Lock()
			if done != last+1 {
				monotonic = false
			}
			last = done
			calls++
			mu.Unlock()
		}
		err := RunLimited(context.Background(), total, 4, limit, progress, func(context.Context, int) bool { return true })
		if err != nil {
			t.Fatalf("RunLimited 失败: %v", err)
		}
		mu.Lock()
		defer mu.Unlock()
		if !monotonic {
			t.Fatal("进度应严格单调递增 1")
		}
		// 达到 limit 后停止派发，未派发的 idx 不回调，故 done 可能小于 total。
		if last > total {
			t.Fatalf("done = %d 不应超过 total %d", last, total)
		}
		if last < limit {
			t.Fatalf("done = %d, want >= limit %d（至少处理 limit 个）", last, limit)
		}
		if calls != last {
			t.Fatalf("回调次数 = %d, want 与最终 done %d 一致", calls, last)
		}
	})
}

// scriptedContext 是测试用 context：Done 返回固定通道，Err 由回调决定，从而可
// 独立控制“Done 是否就绪”和“Err 是否非 nil”。用于确定性覆盖 acquire/dispatch
// 中依赖运行时机的取消分支（真实 context 下二者一致，无法确定性构造）。
type scriptedContext struct {
	done <-chan struct{}
	err  func() error
}

// Deadline 实现 context.Context；无截止时间。
func (c *scriptedContext) Deadline() (time.Time, bool) { return time.Time{}, false }

// Done 返回测试注入的通道。
func (c *scriptedContext) Done() <-chan struct{} { return c.done }

// Err 委托测试注入的回调。
func (c *scriptedContext) Err() error { return c.err() }

// Value 实现 context.Context；无值。
func (c *scriptedContext) Value(any) any { return nil }

// TestAcquireCanceledBeforeToken 覆盖 acquire 执行前的取消检查：不应消耗名额，
// 且恰好回调一次进度。
func TestAcquireCanceledBeforeToken(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := &runner{ctx: ctx, limit: 1}
	r.initLimit()
	var calls int
	r.progress = func(int, int) { calls++ }
	if r.acquire() {
		t.Fatal("已取消时 acquire 应返回 false")
	}
	if calls != 1 {
		t.Fatalf("进度回调次数 = %d, want 1", calls)
	}
	if got := len(r.tokens); got != 1 {
		t.Fatalf("前置取消不应消耗名额，tokens=%d want 1", got)
	}
}

// TestAcquireSelectCancel 覆盖 acquire 在等待名额时从 select 的 ctx.Done 分支
// 退出：Err 为 nil（通过前置检查）但 Done 已关闭。
func TestAcquireSelectCancel(t *testing.T) {
	closed := make(chan struct{})
	close(closed)
	ctx := &scriptedContext{done: closed, err: func() error { return nil }}
	// tokens 无发送者、stop 不关闭：select 只有 ctx.Done 就绪，分支确定。
	r := &runner{ctx: ctx, limit: 1, tokens: make(chan struct{}), stop: make(chan struct{})}
	var calls int
	r.progress = func(int, int) { calls++ }
	if r.acquire() {
		t.Fatal("Done 已关闭时 acquire 应返回 false")
	}
	if calls != 1 {
		t.Fatalf("进度回调次数 = %d, want 1", calls)
	}
}

// TestAcquireStopBranchAndWorkContinue 确定性覆盖 acquire 的 stop 分支（stop 已关闭、
// tokens 无可用名额、ctx 未取消）以及 work 在 acquire 返回 false 时的 continue。
func TestAcquireStopBranchAndWorkContinue(t *testing.T) {
	stop := make(chan struct{})
	close(stop)
	r := &runner{
		ctx:    context.Background(),
		total:  1,
		limit:  1,
		tokens: make(chan struct{}), // 无发送者，select 只剩 stop 就绪
		stop:   stop,
	}
	var calls int
	r.progress = func(done, total int) {
		calls++
		if done != 1 || total != 1 {
			t.Fatalf("进度 = (%d,%d), want (1,1)", done, total)
		}
	}
	jobs := make(chan int, 1)
	jobs <- 0
	close(jobs)
	r.work(jobs)
	if calls != 1 {
		t.Fatalf("进度回调次数 = %d, want 1", calls)
	}
	if got := len(r.tokens); got != 0 {
		t.Fatalf("stop 分支不应消耗名额，tokens=%d want 0", got)
	}
}

// TestAcquireCancelAfterToken 覆盖 acquire 取到名额后二次取消检查：应归还名额
// 并恰好回调一次进度。Err 首次为 nil（通过前置检查）、之后返回 Canceled，以
// 确定性命中“取名额后已取消”的窗口。
func TestAcquireCancelAfterToken(t *testing.T) {
	var errCalls int
	ctx := &scriptedContext{
		done: nil, // 永不就绪，select 只会取到名额
		err: func() error {
			errCalls++
			if errCalls == 1 {
				return nil
			}
			return context.Canceled
		},
	}
	r := &runner{ctx: ctx, limit: 1, tokens: make(chan struct{}, 1), stop: make(chan struct{})}
	r.tokens <- struct{}{}
	var calls int
	r.progress = func(int, int) { calls++ }
	if r.acquire() {
		t.Fatal("取名额后已取消时 acquire 应返回 false")
	}
	if calls != 1 {
		t.Fatalf("进度回调次数 = %d, want 1", calls)
	}
	if got := len(r.tokens); got != 1 {
		t.Fatalf("取名额后取消应归还名额，tokens=%d want 1", got)
	}
}

// TestDispatchSelectCancel 覆盖 dispatch 在 select 中响应 ctx.Done 的分支：
// Err 为 nil（通过循环顶部检查）但 Done 已关闭。
func TestDispatchSelectCancel(t *testing.T) {
	closed := make(chan struct{})
	close(closed)
	ctx := &scriptedContext{done: closed, err: func() error { return nil }}
	r := &runner{ctx: ctx, total: 5}
	jobs := make(chan int) // 无接收者，确保 select 走 ctx.Done
	r.dispatch(jobs)
}

// TestRunLimitedCancelInFlight 验证运行中取消：所有 worker 在途时取消并放行，
// 返回 context.Canceled；取消后不再执行新任务；accepted ≤ limit；进度单调且
// 每个被处理 idx 恰好回调一次；返回后无 goroutine 残留。
//
// 同步方式：worker 在任务内阻塞于 gate 并向 entered 发送信号，主协程收到
// concurrency 个信号即确认所有 worker 均已取到任务并在途，随后 cancel 再关闭
// gate（全程无 sleep 竞态）。
func TestRunLimitedCancelInFlight(t *testing.T) {
	const concurrency = 3
	const total = 100
	const limit = 10

	base := runtime.NumGoroutine()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered := make(chan struct{}, concurrency)
	gate := make(chan struct{})

	var (
		execMu   sync.Mutex
		executed []int
	)
	task := func(_ context.Context, idx int) bool {
		execMu.Lock()
		executed = append(executed, idx)
		execMu.Unlock()
		entered <- struct{}{}
		<-gate
		return true
	}

	var (
		progMu     sync.Mutex
		lastDone   int
		progressOK = true
		progCalls  int
	)
	progress := func(done, _ int) {
		progMu.Lock()
		if done != lastDone+1 {
			progressOK = false
		}
		lastDone = done
		progCalls++
		progMu.Unlock()
	}

	done := make(chan error, 1)
	go func() { done <- RunLimited(ctx, total, concurrency, limit, progress, task) }()

	// 确认全部 worker 均已取到任务并在任务内阻塞。
	for i := 0; i < concurrency; i++ {
		<-entered
	}
	cancel()
	close(gate)

	err := <-done
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("错误 = %v, want context.Canceled", err)
	}

	execMu.Lock()
	got := append([]int(nil), executed...)
	execMu.Unlock()

	progMu.Lock()
	snapshot := cancelInFlightResult{
		executed:   got,
		progressOK: progressOK,
		lastDone:   lastDone,
		progCalls:  progCalls,
	}
	progMu.Unlock()
	assertCancelInFlightResult(t, snapshot, concurrency, limit)

	waitGoroutines(t, base+5)
}

// cancelInFlightResult 汇总运行中取消测试的执行与进度快照，供断言 helper 校验。
type cancelInFlightResult struct {
	// executed 是被执行任务的下标快照（仅应包含在途 worker 的 idx）。
	executed []int
	// progressOK 表示进度是否严格单调递增 1。
	progressOK bool
	// lastDone 是最后一次进度回调的 done 值。
	lastDone int
	// progCalls 是进度回调总次数。
	progCalls int
}

// assertCancelInFlightResult 校验运行中取消后的执行数、accepted 上限与进度不变量。
//
// 所有字段均由调用方在锁内拷贝为快照后传入，避免跨 goroutine 竞争。
func assertCancelInFlightResult(t *testing.T, got cancelInFlightResult, concurrency, limit int) {
	t.Helper()
	if len(got.executed) != concurrency {
		t.Fatalf("执行数 = %d, want %d（取消后不应再执行新 idx）", len(got.executed), concurrency)
	}
	for _, idx := range got.executed {
		if idx < 0 || idx >= concurrency {
			t.Fatalf("执行了非在途 idx=%d（应仅 0..%d）", idx, concurrency-1)
		}
	}
	if len(got.executed) > limit {
		t.Fatalf("accepted=%d 超过 limit=%d", len(got.executed), limit)
	}
	if !got.progressOK {
		t.Fatal("进度应严格单调递增 1")
	}
	if got.progCalls != got.lastDone {
		t.Fatalf("进度回调次数 = %d, want 等于最终 done=%d", got.progCalls, got.lastDone)
	}
	// 所有在途任务都会完成；取消后至多再派发一个刚到达的 idx（随后被跳过），
	// 故 done 只会在 concurrency 与 concurrency+1 之间。
	if got.lastDone < concurrency || got.lastDone > concurrency+1 {
		t.Fatalf("最终 done = %d, want [%d,%d]", got.lastDone, concurrency, concurrency+1)
	}
}

// TestRunLimitedNoGoroutineLeak 验证多轮 RunLimited 后无 goroutine 泄漏。
func TestRunLimitedNoGoroutineLeak(t *testing.T) {
	base := runtime.NumGoroutine()
	for i := 0; i < 30; i++ {
		if err := RunLimited(context.Background(), 50, 8, 10, nil, func(context.Context, int) bool {
			return true
		}); err != nil {
			t.Fatalf("第 %d 次 RunLimited 失败: %v", i, err)
		}
	}
	waitGoroutines(t, base+5)
}
