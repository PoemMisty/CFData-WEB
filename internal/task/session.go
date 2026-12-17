package task

import (
	"context"
	"errors"
	"sync"
	"time"
)

// ErrBusy 表示已有任务正在运行。
var ErrBusy = errors.New("已有任务正在运行")

// TaskFunc 是任务主体；应监听 ctx 取消并尽快返回。
type TaskFunc func(ctx context.Context)

// Observer 由接入层实现（M5），用于接收生命周期与快照更新；可为 nil。
//
// 两个回调都在 Session 释放锁之后调用，回调内可安全调用 Snapshot()。回调 panic
// 会被本包 recover 以保护进程（对齐 legacy safeGo 的进程级恢复意图）；接入层应
// 自行记录/上报异常，不能依赖回调 panic 影响任务生命周期。
type Observer interface {
	// TaskEnded 在任务结束且已释放运行态后调用一次。
	TaskEnded(Result)
	// SnapshotUpdated 在快照变化后调用，参数为深拷贝快照。
	SnapshotUpdated(Snapshot)
}

// Session 是单任务生命周期会话；状态保存在实例内，由 Manager 负责全局仲裁。
type Session struct {
	manager    *Manager
	obs        Observer
	mu         sync.Mutex
	running    bool
	background bool
	cancel     context.CancelFunc
	snapshot   Snapshot
}

// NewSession 创建绑定到 m 的会话；m 为 nil 时新建一个独立 Manager。
func NewSession(m *Manager, obs Observer) *Session {
	if m == nil {
		m = NewManager()
	}
	return &Session{manager: m, obs: obs}
}

// Start 以 parent 为父 ctx 启动异步任务；已有任务运行返回 false。
//
// 成功时初始化“准备中”快照并启动 goroutine，任务结束后 release 恰一次并回调
// Observer.TaskEnded。panic 会被恢复为 OutcomePanic。parent 为 nil 时使用
// context.Background()。
func (s *Session) Start(parent context.Context, label, mode string, params map[string]any, fn TaskFunc) bool {
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	if !s.begin(cancel, label, mode, params) {
		cancel()
		return false
	}
	go func() {
		defer cancel()
		res := runGuarded(ctx, fn)
		s.endTask()
		s.notifyEnded(res)
	}()
	return true
}

// Run 同步执行任务；已有任务运行返回 (零值, ErrBusy)。
//
// panic 被恢复为 OutcomePanic 并通过 Result 返回（error 返回值为 nil）；结束后同样
// 回调 Observer.TaskEnded。ctx 为 nil 时使用 context.Background()。
func (s *Session) Run(ctx context.Context, fn TaskFunc) (Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if !s.begin(cancel, "", "", nil) {
		return Result{}, ErrBusy
	}
	res := runGuarded(runCtx, fn)
	s.endTask()
	s.notifyEnded(res)
	return res, nil
}

// Stop 取消运行中的任务；后台会话会先置“正在停止”快照并通知。
//
// 返回是否发出了取消信号；无运行中任务时返回 false。
func (s *Session) Stop() bool {
	s.mu.Lock()
	cancel := s.cancel
	background := s.background
	running := s.running
	if !running || cancel == nil {
		s.mu.Unlock()
		return false
	}
	if background {
		s.snapshot.Phase = "正在停止"
		s.snapshot.Message = "已发送停止信号，正在整理当前可用结果"
		s.snapshot.UpdatedAt = time.Now()
	}
	s.mu.Unlock()
	cancel()
	if background {
		s.notifySnapshot()
	}
	return true
}

// CancelSilently 取消运行中的任务但不修改快照；返回是否发出了取消信号。
func (s *Session) CancelSilently() bool {
	s.mu.Lock()
	cancel := s.cancel
	running := s.running
	s.mu.Unlock()
	if !running || cancel == nil {
		return false
	}
	cancel()
	return true
}

// EnableBackground 把运行中的会话标记为后台任务并登记到 Manager；无运行中任务返回 false。
//
// 持 Session 锁内调用 manager.setBackground（session→manager 方向），与 endTask 的
// “结束→release→清后台指针”互斥，避免登记已结束的会话；解锁后重新读取当前快照
// 通知，若任务已自然结束则发送 Running:false。
//
// 注意：通知需在锁外进行，故“读快照→回调”非原子。若 endTask 恰在两者之间完成，
// 仍可能把重新读到的 Running:true 排在 endTask 的 Running:false 之后；该极窄乱序
// 与“Observer 回调必须在锁外”同源，权威状态以 Session.Snapshot()/Running() 与
// Manager.CurrentBackground() 为准（接入层不应仅凭单条快照判定是否运行）。
func (s *Session) EnableBackground() bool {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return false
	}
	s.background = true
	s.snapshot.Running = true
	s.snapshot.UpdatedAt = time.Now()
	s.manager.setBackground(s)
	s.mu.Unlock()
	s.notifySnapshot()
	return true
}

// ShouldCancelOnDisconnect 报告断连时是否应取消任务（运行中且非后台）。
func (s *Session) ShouldCancelOnDisconnect() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running && !s.background
}

// Running 报告当前是否有任务在运行。
func (s *Session) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running
}

// Snapshot 返回当前快照的深拷贝（Params 递归复制），可安全在回调外使用。
func (s *Session) Snapshot() Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snapshot.clone()
}

// Update 先设置 UpdatedAt 再在持锁下执行 fn，并在释放锁后通知快照更新。
//
// fn 在持锁下执行，不得调用本 Session 的其他方法（如 Snapshot/Stop），否则会自死锁；
// fn 应只修改传入的快照。fn 内 panic 时锁通过 defer 保证释放，panic 继续向调用方
// 传播且不发送通知。仅在任务运行期调用；任务结束后应停止调用（本包不额外拦截，
// 由接入层保证）。
func (s *Session) Update(fn func(*Snapshot)) {
	var snapshot Snapshot
	func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.snapshot.UpdatedAt = time.Now()
		if fn != nil {
			fn(&s.snapshot)
		}
		snapshot = s.snapshot.clone()
	}()
	s.notify(snapshot)
}

// SetProgress 设置阶段/消息与进度，total>0 时按 current/total 计算 Percent 并通知。
// 仅在任务运行期调用；任务结束后应停止调用（本包不额外拦截，由接入层保证）。
func (s *Session) SetProgress(phase, message string, current, total int) {
	var snapshot Snapshot
	func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.snapshot.Phase = phase
		s.snapshot.Message = message
		s.snapshot.Current = current
		s.snapshot.Total = total
		if total > 0 {
			s.snapshot.Percent = float64(current) / float64(total) * 100
		}
		s.snapshot.UpdatedAt = time.Now()
		snapshot = s.snapshot.clone()
	}()
	s.notify(snapshot)
}

// begin 占用全局名额并初始化会话状态；失败时不改变会话。
func (s *Session) begin(cancel context.CancelFunc, label, mode string, params map[string]any) bool {
	if !s.manager.acquire() {
		return false
	}
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		s.manager.release(s)
		return false
	}
	now := time.Now()
	s.running = true
	s.background = false
	s.cancel = cancel
	s.snapshot = Snapshot{
		Label:     label,
		Mode:      mode,
		Phase:     "准备中",
		Message:   "任务准备中",
		Running:   true,
		StartedAt: now,
		UpdatedAt: now,
		Params:    cloneParams(params),
	}
	s.mu.Unlock()
	s.notifySnapshot()
	return true
}

// endTask 结束运行态、释放全局名额并通知快照；release 恰调用一次。
func (s *Session) endTask() {
	s.mu.Lock()
	if s.running {
		s.running = false
		s.cancel = nil
		s.snapshot.Running = false
		s.snapshot.UpdatedAt = time.Now()
	}
	s.background = false
	s.mu.Unlock()
	// 先释放 session 锁再取 manager 锁，保证与 EnableBackground 的 session→manager
	// 方向一致，且不与任何路径形成 manager→session 反向嵌套。
	s.manager.release(s)
	s.notifySnapshot()
}

// isBackground 在 session 锁下返回后台标记。
func (s *Session) isBackground() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.background
}

// notifySnapshot 读取当前快照并通知（必须在锁外调用）。
func (s *Session) notifySnapshot() {
	s.notify(s.Snapshot())
}

// notify 把快照交给 Observer；obs 为 nil 时忽略，回调 panic 被 recover。
func (s *Session) notify(snapshot Snapshot) {
	if s.obs == nil {
		return
	}
	// 回调在锁外执行，但仍需隔离接入层 panic，避免拖垮任务 goroutine/进程。
	defer func() { _ = recover() }()
	s.obs.SnapshotUpdated(snapshot)
}

// notifyEnded 把结束结果交给 Observer；obs 为 nil 时忽略，回调 panic 被 recover。
func (s *Session) notifyEnded(res Result) {
	if s.obs == nil {
		return
	}
	defer func() { _ = recover() }()
	s.obs.TaskEnded(res)
}

// runGuarded 执行 fn 并恢复 panic，按优先级 panic > ctx 取消 > 正常完成分类。
func runGuarded(ctx context.Context, fn TaskFunc) Result {
	var (
		panicked   bool
		panicValue any
	)
	func() {
		defer func() {
			if r := recover(); r != nil {
				panicked = true
				panicValue = r
			}
		}()
		if fn != nil {
			fn(ctx)
		}
	}()
	if panicked {
		return Result{Outcome: OutcomePanic, Err: panicToError(panicValue)}
	}
	if ctx.Err() != nil {
		return Result{Outcome: OutcomeStopped}
	}
	return Result{Outcome: OutcomeComplete}
}
