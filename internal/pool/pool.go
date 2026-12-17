package pool

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
)

// ProgressFunc 是进度回调。
//
// done 为已完成（含被跳过的）任务数，total 为任务总数。Run/RunLimited 内部
// 已把回调串行化，因此实现无需自行加锁；done 严格递增且不超过 total。
type ProgressFunc func(done, total int)

// Run 并发执行 total 个任务（idx 0..total-1），最多 concurrency 个并行。
//
// concurrency<=0 视为 1；total<=0 直接返回 nil。ctx 取消后不再派发新任务，
// 返回 ctx.Err()。单个任务 panic 会被 recover 并记录，不影响其它任务；全部
// 结束后若有 panic 则返回首个 panic 错误（优先于 ctx.Err()）。progress 可为 nil。
func Run(ctx context.Context, total, concurrency int, progress ProgressFunc, task func(ctx context.Context, idx int)) error {
	return run(ctx, total, concurrency, 0, progress, func(ctx context.Context, idx int) bool {
		task(ctx, idx)
		return true
	})
}

// RunLimited 与 Run 类似，但当“已接受”（task 返回 true）数量达到 limit 时
// 停止执行/派发新任务（limit<=0 表示不限制）。
//
// 通过执行前预留名额（已接受 + 执行中 ≤ limit）保证已接受数严格不超过 limit；
// task 返回 false 时归还名额。ctx 取消与 panic 语义同 Run。progress 可为 nil。
func RunLimited(ctx context.Context, total, concurrency, limit int, progress ProgressFunc, task func(ctx context.Context, idx int) (accepted bool)) error {
	return run(ctx, total, concurrency, limit, progress, task)
}

// runner 持有单次 Run/RunLimited 调用的共享状态。
//
// 所有字段仅在本次调用内可见，不跨调用共享（无包级可变状态）。worker 通过固定
// jobs 通道领取任务；接受数与进度用原子量 + 互斥锁保护，panic 用 sync.Once 记录
// 首个。
type runner struct {
	ctx      context.Context
	total    int
	limit    int
	progress ProgressFunc
	task     func(context.Context, int) bool

	accepted  atomic.Int64
	done      atomic.Int64
	progressM sync.Mutex
	panicOnce sync.Once
	panicErr  error

	tokens   chan struct{}
	stop     chan struct{}
	stopOnce sync.Once
}

// run 是 Run/RunLimited 的共享实现：构造 runner、启动固定数量 worker、派发任务
// 并等待结束。task 返回是否“接受”该 idx；limit<=0 时不限流且忽略返回值。
//
// 返回优先级：首个 panic 错误 > ctx.Err() > nil。
func run(ctx context.Context, total, concurrency, limit int, progress ProgressFunc, task func(context.Context, int) bool) error {
	if total <= 0 {
		return nil
	}
	if concurrency <= 0 {
		concurrency = 1
	}
	if concurrency > total {
		concurrency = total
	}

	r := &runner{ctx: ctx, total: total, limit: limit, progress: progress, task: task}
	r.initLimit()

	jobs := make(chan int)
	var wg sync.WaitGroup
	wg.Add(concurrency)
	for i := 0; i < concurrency; i++ {
		go func() {
			defer wg.Done()
			r.work(jobs)
		}()
	}
	r.dispatch(jobs)
	close(jobs)
	wg.Wait()
	return r.result()
}

// initLimit 在 limit>0 时初始化名额与停止通道。
//
// tokens 容量为 limit，代表“已接受 + 执行中”的可用名额；初始化需向通道写入
// limit 个 token，复杂度 O(limit)。limit 由调用方按结果/并发上限配置，通常为
// 小规模（几十到几千），可接受；若将来需要极大上限，可改为原子计数 + 条件变量
// 以消除初始化开销。limit<=0 时 tokens/stop 为 nil，受限逻辑全部短路。
func (r *runner) initLimit() {
	if r.limit <= 0 {
		return
	}
	r.tokens = make(chan struct{}, r.limit)
	for i := 0; i < r.limit; i++ {
		r.tokens <- struct{}{}
	}
	r.stop = make(chan struct{})
}

// result 汇总返回值：panic 优先，其次 ctx.Err()，否则 nil。
func (r *runner) result() error {
	if r.panicErr != nil {
		return r.panicErr
	}
	return r.ctx.Err()
}

// reportProgress 递增已完成计数并串行回调 progress。
func (r *runner) reportProgress() {
	r.progressM.Lock()
	d := r.done.Add(1)
	if r.progress != nil {
		r.progress(int(d), r.total)
	}
	r.progressM.Unlock()
}

// execute 执行单个任务并 recover panic；panic 视为未接受。
func (r *runner) execute(idx int) (accepted bool) {
	defer func() {
		if rec := recover(); rec != nil {
			r.panicOnce.Do(func() { r.panicErr = fmt.Errorf("pool: 任务 panic: %v", rec) })
			accepted = false
		}
	}()
	return r.task(r.ctx, idx)
}

// stopDispatch 关闭 stop（幂等），通知派发与等待名额的 worker 停止。
func (r *runner) stopDispatch() {
	if r.stop != nil {
		r.stopOnce.Do(func() { close(r.stop) })
	}
}

// work 是单个 worker 的主循环：从 jobs 取 idx，受限模式下等待名额后执行，
// 每处理一个 idx 回调一次进度。
func (r *runner) work(jobs <-chan int) {
	for idx := range jobs {
		if !r.acquire() {
			continue
		}
		ok := r.execute(idx)
		r.release(ok)
		r.reportProgress()
	}
}

// acquire 在受限模式下为当前任务预留名额；返回 false 表示该 idx 应跳过（已取消、
// 已达上限或等待期间被停止），并已回调进度。
//
// 取消优先：取出 idx 后、执行前再次检查 ctx，避免已取出但尚未执行的任务在取消
// 后仍执行。取消只保证不再派发/执行新任务，已在执行的任务由任务自身通过 ctx
// 尽快返回。取得名额后再次确认未取消，若等待期间被取消则归还名额并跳过。非受限
// 模式直接返回 true（保持 Run 的既有语义）。
func (r *runner) acquire() bool {
	if r.limit <= 0 {
		return true
	}
	if r.ctx.Err() != nil {
		r.reportProgress()
		return false
	}
	select {
	case <-r.stop:
		r.reportProgress()
		return false
	case <-r.ctx.Done():
		r.reportProgress()
		return false
	case <-r.tokens:
	}
	if r.ctx.Err() != nil {
		// 归还名额（见 release 的不变量：此时通道必有空位），再跳过该 idx。
		r.tokens <- struct{}{}
		r.reportProgress()
		return false
	}
	return true
}

// release 在受限模式下处理名额：接受则计入并可能触发停止，未接受则归还名额。
// 非受限模式忽略 accepted。
//
// 不变量：tokens 中可用名额 = limit - 已接受 - 执行中；因此“已接受 + 执行中”
// 始终 ≤ limit，已接受数严格 ≤ limit。
func (r *runner) release(accepted bool) {
	if r.limit <= 0 {
		return
	}
	if accepted {
		if r.accepted.Add(1) >= int64(r.limit) {
			r.stopDispatch()
		}
		return
	}
	// 未接受（含 panic）：归还名额，允许后续任务继续执行。
	r.tokens <- struct{}{}
}

// dispatch 顺序派发 idx；ctx 取消、stop 关闭或已接受数达到 limit 时停止。
func (r *runner) dispatch(jobs chan<- int) {
	for i := 0; i < r.total; i++ {
		// 先检查取消，避免 ctx 已取消时 select 仍随机选中 jobs 发送分支。
		if r.ctx.Err() != nil {
			return
		}
		if r.limit > 0 && r.accepted.Load() >= int64(r.limit) {
			return
		}
		select {
		case <-r.ctx.Done():
			return
		case <-r.stop:
			return
		case jobs <- i:
		}
	}
}
