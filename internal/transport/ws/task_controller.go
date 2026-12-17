package ws

import (
	"context"
	"sync"

	"github.com/PoemMisty/CFData-WEB/internal/task"
)

// taskPanicErrorMessage 是 task/ended 在 panic 时下发的固定面向用户文案。
//
// panic 原文（可能含路径、令牌、代理 userinfo 等）只写服务端日志，绝不下发
// 给任何客户端；这是相对 legacy 直接下发 error 原文的有意安全差异。
const taskPanicErrorMessage = "任务执行异常，请查看服务端日志"

// taskStopLogMessage 是强制停止任务时经 system/log 输出的固定文案。
//
// Stop 与 Start 的 starting 窗口补发停止共用该文案，保证两条路径完全一致；
// 文案不含任何任务细节，可安全广播给所有连接。
const taskStopLogMessage = "已发送强制终止信号，正在清理当前任务..."

// TaskController 是 ws 层全局单任务控制器。
//
// 它持有进程内唯一任务的 *task.Manager 与当前 *task.Session，并把 task 包在
// 锁外回调的 Observer 事件映射为 task/snapshot、task/ended 广播。所有状态保存在
// 实例内，无包级可变状态；Start/Stop/Snapshot 与 Observer 回调均可并发调用。
//
// 并发约束：
//   - 会话的读取、替换、starting/pendingStop 标记都在 mu 下完成；
//   - Observer 回调只读取其绑定的会话，全程不获取控制器锁，广播亦然；
//   - Start 在释放控制器锁后再调用 Session.Start，避免初始快照广播阻塞其他
//     操作，同时用 starting 标记阻止并发 Start 破坏当前会话；starting 期间的
//     停止请求会挂起为 pendingStop，待 Start 返回后补发。
//   - 锁序固定为 TaskController.mu → Session.mu（Stop/Snapshot/hasRunningLocked）；
//     禁止在 Session.Update(fn) 的 fn 内回调**会获取控制器锁**的控制器方法（如
//     Start/Stop/Snapshot/AnyRunning），避免 Session→Controller 反向锁序；无锁的
//     broadcast helper 属例外。
type TaskController struct {
	// manager 是全局单任务仲裁器，保证同一时刻仅一个任务运行。
	manager *task.Manager
	// mu 保护 session/starting/pendingStop；禁止在锁内调用可能长时间阻塞的广播。
	mu sync.Mutex
	// session 是当前/最近一次会话；任务结束后保留但 Running() 为 false。
	session *task.Session
	// starting 表示已有 Start 正在登记会话，防止并发 Start 互相覆盖 session。
	starting bool
	// pendingStop 表示 starting 窗口收到过停止请求，待 Session.Start 返回后补发。
	pendingStop bool
	// pendingStopSilent 记录 pendingStop 对应的 silent 语义。
	//
	// starting 窗口内多次 Stop 采用后到覆盖（last-wins）语义：每次 Stop 都重写该
	// 字段，最终由最后一次调用决定补发时是否静默。
	pendingStopSilent bool
	// broadcaster 是下行广播目标；nil 时静默丢弃任务事件。
	broadcaster Broadcaster
	// logs 是系统日志总线，用于 Stop 固定文案与下发失败告警；可为 nil。
	logs *LogHub
	// logf 是可选的内部错误日志回调；panic 原文仅经此写服务端日志，可为 nil。
	logf func(string, ...any)
	// results 是实例级最近结果 CSV 状态，供官方/非标任务写盘与远端上传读取。
	results *resultStore
}

// NewTaskController 创建任务控制器。
//
// 参数：
//   - manager：全局任务仲裁器，nil 时内部新建 task.NewManager()；
//   - b：下行广播目标，可为 nil（任务事件静默丢弃）；
//   - logs：系统日志总线，可为 nil；
//   - logf：内部错误日志回调（格式同 fmt.Printf），可为 nil；用于只写服务端
//     日志的 panic 原文等敏感细节。
//
// 返回的控制器可安全并发使用。
func NewTaskController(manager *task.Manager, b Broadcaster, logs *LogHub, logf func(string, ...any)) *TaskController {
	if manager == nil {
		manager = task.NewManager()
	}
	return &TaskController{manager: manager, broadcaster: b, logs: logs, logf: logf, results: newResultStore(logf)}
}

// AnyRunning 报告当前是否有任务在运行，委托给底层 Manager。
func (c *TaskController) AnyRunning() bool {
	return c.manager.AnyRunning()
}

// TaskBody 是任务主体，额外拿到本次任务绑定的 *task.Session。
//
// 参数：
//   - ctx：任务上下文，取消时应尽快返回；
//   - session：本次任务专属会话，任务体内可调用其 SetProgress/Update 更新进度与
//     任务快照。
//
// 并发约束：session 绑定本次任务，任务体内**不得**回调会获取控制器锁的
// TaskController 方法（如 Start/Stop/Snapshot/AnyRunning），否则会形成
// Session→Controller 的反向锁序。无锁的 broadcast helper 属例外：官方任务体在
// 回调中通过异步队列调用 ctrl.broadcast 广播结果，不获取控制器锁；进度更新仍
// 只能走 session 自身方法。
type TaskBody func(ctx context.Context, session *task.Session)

// Start 以 parent 为父上下文启动一个全局任务并登记为当前会话。
//
// 参数：
//   - parent：任务父上下文，nil 交由 task 包回退为 Background；
//   - label/mode/params：任务展示与模式信息，写入初始快照；
//   - body：任务主体，可通过注入的 session 更新进度，应监听 ctx 取消并尽快返回。
//
// 返回 true 表示任务已登记并启动；已有并发 Start 或运行中任务时返回 false，
// 且不覆盖当前运行会话。Starting 期间的初始快照等 Observer 回调在控制器锁外
// 广播，避免写超时阻塞 Stop/Snapshot。
func (c *TaskController) Start(parent context.Context, label, mode string, params map[string]any, body TaskBody) bool {
	c.mu.Lock()
	if c.starting || c.hasRunningLocked() {
		c.mu.Unlock()
		return false
	}
	observer := &taskObserver{controller: c}
	session := task.NewSession(c.manager, observer)
	observer.session = session
	// 先登记 session 与 starting，再释放锁调用 Session.Start：可阻止并发 Start
	// 在 Start 返回前替换会话，同时保证回调广播不持有控制器锁。
	c.session = session
	c.starting = true
	c.mu.Unlock()

	// 包装任务体把本次会话注入回调；session 指针在 Start 返回前即已固定，任务体内
	// 更新进度不会触碰控制器锁。
	ok := session.Start(parent, label, mode, params, func(ctx context.Context) {
		if body != nil {
			body(ctx, session)
		}
	})

	c.mu.Lock()
	c.starting = false
	if !ok {
		// 启动失败（例如 Manager 已被其他会话占用）时清理本次占位与挂起停止，
		// 避免留下非运行会话或误伤后续任务。
		if c.session == session {
			c.session = nil
		}
		c.pendingStop = false
		c.pendingStopSilent = false
		c.mu.Unlock()
		return false
	}
	stopPending := c.pendingStop
	stopSilent := c.pendingStopSilent
	c.pendingStop = false
	c.pendingStopSilent = false
	c.mu.Unlock()

	if stopPending {
		// starting 窗口内的停止请求只作用于**本次 session**，而不是补发时刻的
		// c.session：若任务极快结束且已有并发 Start 替换了当前会话，走 c.Stop
		// 会误停新任务。Session 线程安全，取消与日志均在控制器锁外进行。
		if c.stopBoundSession(session, stopSilent) && !stopSilent && c.logs != nil {
			c.logs.Log(LogLevelInfo, "task", taskStopLogMessage)
		}
	}
	return true
}

// Stop 停止当前任务。
//
// silent=true 调用 CancelSilently（不修改快照）；否则调用 Stop（后台任务会先
// 置“正在停止”快照）。返回是否实际发出了取消信号或已挂起停止请求；无运行中
// 任务时返回 false 且不输出日志。
//
// 并发语义：始终在持有控制器锁时对固定会话执行取消，避免解锁后被新会话替换的
// TOCTOU；停止日志在解锁后通过 LogHub 广播，避免持锁写客户端。若 Start 已登记
// 会话但 Session.Start 尚未返回（starting），则记录 pendingStop 并立即返回 true，
// 由 Start 返回后补发取消。
func (c *TaskController) Stop(silent bool) bool {
	c.mu.Lock()
	if c.starting {
		// starting 窗口的停止请求后到覆盖：以最后一次调用的 silent 为准。
		c.pendingStop = true
		c.pendingStopSilent = silent
		c.mu.Unlock()
		return true
	}
	session := c.session
	if session == nil {
		c.mu.Unlock()
		return false
	}

	// 锁内固定当前会话并发送取消，避免解锁后被新会话替换的 TOCTOU；
	// 日志移到解锁后，避免持锁写客户端。
	stopped := c.stopBoundSession(session, silent)
	c.mu.Unlock()
	if !stopped {
		return false
	}
	if !silent && c.logs != nil {
		c.logs.Log(LogLevelInfo, "task", taskStopLogMessage)
	}
	return true
}

// stopBoundSession 对**指定会话**发送取消信号并返回是否实际发出。
//
// 该 helper 只操作传入的 session，不解析也不修改 c.session，也不写日志，因此
// Start 补发（锁外）与 Stop（控制器锁内固定会话）可共用同一取消逻辑；加锁策略
// 与停止日志由调用方负责。session 为 nil 时返回 false。
func (c *TaskController) stopBoundSession(session *task.Session, silent bool) bool {
	if session == nil {
		return false
	}
	if silent {
		return session.CancelSilently()
	}
	return session.Stop()
}

// Snapshot 返回当前运行中任务的快照深拷贝。
//
// 仅当当前会话快照仍标记 Running 时返回 true；任务已结束或无任务时返回
// (零值, false)。在持有控制器锁期间读取会话快照并判定 Running，避免解锁后
// 会话被替换造成的 TOCTOU；锁序为 c.mu → Session.mu。
func (c *TaskController) Snapshot() (task.Snapshot, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session == nil {
		return task.Snapshot{}, false
	}
	snapshot := c.session.Snapshot()
	if !snapshot.Running {
		return task.Snapshot{}, false
	}
	return snapshot, true
}

// hasRunningLocked 在持有控制器锁时判断当前会话是否运行。
//
// 返回值仅用于 Start 的前置检查；Session.Running 自身持有 Session 锁，且本包
// 不存在 Session→TaskController 的反向加锁路径，因此不会与 Observer 回调
// 形成锁环。
func (c *TaskController) hasRunningLocked() bool {
	return c.session != nil && c.session.Running()
}

// broadcast 把 data 包装为指定类型、空 id 的下行事件并广播。
//
// broadcaster 为 nil 时静默返回。构造信封失败（如快照 Params 含不可序列化
// 值）时仅通过日志总线记录固定文案，不向客户端回写内部错误。广播使用带
// broadcastTimeout 预算的上下文同步执行，最坏整次广播受该时间上界约束；
// 单个慢连接仍由 Client.Send 的 min(ctx, writeTimeout) 断开。
func (c *TaskController) broadcast(typ string, data any) {
	if c.broadcaster == nil {
		return
	}
	env, err := NewEnvelope(typ, "", data)
	if err != nil {
		if c.logs != nil {
			c.logs.Log(LogLevelError, "task", "任务下行消息序列化失败，已跳过广播")
		}
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), broadcastTimeout)
	defer cancel()
	c.broadcaster.Broadcast(ctx, env)
}

// namespaceForMode 返回任务模式对应的命名空间前缀；未知模式返回空串。
//
// 仅对已定义命名空间的白名单（official/nsb/compact/reallink/speed）返回非空，
// 用于在 task/snapshot、task/ended 之外**额外**广播 <mode>/progress、<mode>/complete。
// 白名单同时避免把任意 mode 拼进消息类型造成协议污染。
func namespaceForMode(mode string) string {
	switch mode {
	case "official", "nsb", "compact", "reallink", "speed":
		return mode
	default:
		return ""
	}
}

// taskObserver 把某个具体会话的生命周期事件映射为 ws 下行事件。
//
// 每个会话独立包装并绑定自身指针，确保 TaskEnded 读取的是该会话的最终快照，
// 而不是可能已被新任务替换的控制器当前会话。
type taskObserver struct {
	// controller 是负责广播的控制器。
	controller *TaskController
	// session 是本 Observer 绑定的会话，仅用于读取最终快照。
	session *task.Session
}

// SnapshotUpdated 广播 task/snapshot（空 id），并额外广播命名空间进度事件。
//
// 顺序固定：先 task/snapshot，再按 mode 白名单广播 <ns>/progress（负载复用
// taskSnapshotPayload）。未知 mode 只发 task/snapshot，不拼接任意类型名。
func (o *taskObserver) SnapshotUpdated(snapshot task.Snapshot) {
	payload := taskSnapshotPayload{Snapshot: snapshot}
	o.controller.broadcast(TypeTaskSnapshot, payload)
	if ns := namespaceForMode(snapshot.Mode); ns != "" {
		o.controller.broadcast(ns+"/progress", payload)
	}
}

// TaskEnded 广播 task/ended（空 id），负载含 outcome、最终快照与可选 error。
//
// panic 时 error 只下发固定文案 taskPanicErrorMessage，避免泄露 panic 原文中的
// 路径/令牌/代理 userinfo；原文仅经注入的 logf 脱敏后写服务端日志。其余结束
// 原因不带 error 字段。
func (o *taskObserver) TaskEnded(result task.Result) {
	snapshot := o.session.Snapshot()
	payload := taskEndedPayload{
		Outcome:     result.Outcome.String(),
		Snapshot:    snapshot,
		RateLimited: snapshot.RateLimited,
	}
	if result.Outcome == task.OutcomePanic {
		payload.Error = taskPanicErrorMessage
		if result.Err != nil {
			if logf := o.controller.logf; logf != nil {
				logf("WS task/ended panic: %s", sanitizeLogField(result.Err.Error()))
			}
		}
	}
	// 先 task/ended 再按最终快照 mode 广播 <ns>/complete，二者负载一致；前端按
	// startedAt|outcome 去重，协议字段不新增。
	o.controller.broadcast(TypeTaskEnded, payload)
	if ns := namespaceForMode(payload.Snapshot.Mode); ns != "" {
		o.controller.broadcast(ns+"/complete", payload)
	}
}
