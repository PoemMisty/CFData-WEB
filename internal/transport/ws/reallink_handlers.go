package ws

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/model"
	"github.com/PoemMisty/CFData-WEB/internal/netx"
	"github.com/PoemMisty/CFData-WEB/internal/reallink"
	"github.com/PoemMisty/CFData-WEB/internal/task"
)

// reallink/ 命名空间的消息类型常量，取值与前端 `web/src/lib/ws/protocol.ts` 一致。
const (
	// TypeReallinkStart 是启动链路复验的上行请求。
	TypeReallinkStart = "reallink/start"
	// TypeReallinkResult 是链路复验保留项下行事件，负载为 {result}（复用 nsb/result）。
	//
	// reallink/progress 与 reallink/complete 由任务控制器按 mode=reallink 广播。
	TypeReallinkResult = "reallink/result"
)

// reallink 处理器使用的固定面向用户文案与日志归属域。
//
// 业务失败只写 system/log 与任务快照，不返回 system/error；固定文案不含路径、
// 域名、URL 或原始网络错误，细节仅经 logf 脱敏后写服务端日志。
const (
	// reallinkLogScope 是 system/log 的归属域。
	reallinkLogScope = "reallink"
	// reallinkLabel 是任务展示名称。
	reallinkLabel = "链路复验"
	// reallinkBusyMessage 是已有任务运行时的固定提示。
	reallinkBusyMessage = "已有任务在运行，链路复验未启动"
	// reallinkValidateMessage 是参数校验失败的固定提示。
	reallinkValidateMessage = "链路复验参数校验失败，请查看服务端日志"
	// reallinkNoTargetMessage 是没有可复验目标（最近非标结果为空）的固定提示。
	reallinkNoTargetMessage = "暂无非标结果可复验，请先扫描"
	// reallinkStartFailedMessage 是启动阶段（如 panic）失败的固定提示。
	reallinkStartFailedMessage = "链路复验启动失败，请查看服务端日志"
	// reallinkFailedMessage 是复验执行失败的固定提示。
	reallinkFailedMessage = "链路复验失败，请查看服务端日志"
	// reallinkPreparingMessage 是复验准备阶段的固定提示。
	reallinkPreparingMessage = "正在复验链路"
	// reallinkCompletedTemplate 是复验完成快照的消息模板（保留数、剔除数）。
	reallinkCompletedTemplate = "链路复验完成，保留 %d 个，剔除 %d 个"
	// reallinkThreads 是链路复验固定并发数，直接复用 reallink.DefaultThreads（10）
	// 以保持后端 CLI/WS 同源。
	//
	// 有意不复用 cfg.NSB.Threads（默认 100）：链路复验为真实 TCP/TLS/HTTP 探针，
	// 并发过高易触发上游 429；该值同时写入任务快照参数 threads。
	reallinkThreads = reallink.DefaultThreads
)

// reallinkReasonCount 是单个失败原因的计数项。
type reallinkReasonCount struct {
	// reason 是经安全过滤后的失败分类标签。
	reason string
	// count 是该分类的失败次数。
	count int
}

// reallinkResultCounts 是链路复验结束阶段可安全展示的计数汇总。
type reallinkResultCounts struct {
	// completed 是已执行并记录结果的条目数（保留+剔除）。
	completed int
	// total 是本次复验目标总数。
	total int
	// kept 是保留数。
	kept int
	// removed 是已记录失败的剔除数。
	removed int
	// rateLimited 是观测到的 429 限流次数。
	rateLimited int
	// reasons 是稳定的失败原因计数摘要，无失败时为空串。
	reasons string
}

// reallinkHandlers 是 reallink/ 处理器的实例级状态与可注入依赖。
//
// 所有字段均属于单个注册实例，无包级可变状态；filter/dialerFor 为测试 seam，
// 默认指向真实实现，测试可替换为假实现以在不联网的前提下确定性触发进度、
// 返回保留/剔除结果与错误。
type reallinkHandlers struct {
	// ctrl 是全局任务控制器。
	ctrl *TaskController
	// store 是实例级配置存储，读取当前配置基线。
	store *config.Store
	// logs 是系统日志总线，业务失败/忙碌提示经此下发。
	logs *LogHub
	// logf 是服务端内部日志回调，已脱敏；默认 no-op。
	logf func(string, ...any)
	// state 是共享的最近非标结果内存态，提供复验目标并在成功后替换为保留项。
	state *nsbState
	// filter 执行链路复验；默认 reallink.Filter。
	filter func(context.Context, []model.IPTestResult, reallink.Options) (reallink.Result, error)
	// dialerFor 构造拨号器；默认 dialerFor。
	dialerFor func(config.File) *netx.Dialer
	// beforeStart 是启动前可选测试钩子；非 nil 时在 runStart 调用 ctrl.Start 之前执行，
	// 用于测试中确定性阻塞启动阶段。生产恒为 nil。
	beforeStart func()
	// afterFilter 是 filter 返回后的可选测试钩子；非 nil 时在入队结果前执行，
	// 用于测试中确定性触发 drain 期间取消。生产恒为 nil。
	afterFilter func()
	// starting 标记是否已有一次启动登记正在进行，防止并发重复发起。
	//
	// 用 atomic.Bool 在处理器读循环内做 CompareAndSwap，保证同一时刻只有一次
	// 启动；启动成功或失败返回后由 runStart 的 defer 复位。
	starting atomic.Bool
}

// newReallinkHandlers 构造链路复验处理器实例并填充真实实现。
//
// state 必须是 NSB 处理器返回的同一共享实例（非 nil）；本函数不再为 nil 兜底，
// 以免链路复验在无共享结果时静默使用一个永远为空的私有状态。调用方（含注册
// 入口）应保证传入非 nil；logf 为 nil 时退化为 no-op。
func newReallinkHandlers(ctrl *TaskController, store *config.Store, logs *LogHub, logf func(string, ...any), state *nsbState) *reallinkHandlers {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &reallinkHandlers{
		ctrl:      ctrl,
		store:     store,
		logs:      logs,
		logf:      logf,
		state:     state,
		filter:    reallink.Filter,
		dialerFor: dialerFor,
	}
}

// RegisterReallinkHandlers 注册 reallink/ 命名空间的链路复验处理器。
//
// 参数：
//   - reg：目标注册表，必须非 nil；
//   - ctrl：全局任务控制器，必须非 nil；
//   - store：实例级配置存储，必须非 nil，用于读取配置基线；
//   - logs：系统日志总线，可为 nil（nil 时安全 no-op）；
//   - logf：可选服务端日志回调；nil 时静默；
//   - state：与 NSB 处理器共享最近非标结果的内存态，必须非 nil（链路复验始终
//     从该状态读取复验目标）。
//
// 注册 reallink/start 一个上行请求处理器；reallink/result 由任务体经异步广播
// 队列下发，reallink/progress、reallink/complete 由任务控制器按 mode=reallink
// 广播。任一类型重复注册或参数非法（含 state 为 nil）时返回错误，已注册处理器
// 不回滚。
func RegisterReallinkHandlers(reg *Registry, ctrl *TaskController, store *config.Store, logs *LogHub, logf func(string, ...any), state *nsbState) error {
	if reg == nil {
		return errors.New("链路复验处理器注册表不能为 nil")
	}
	if ctrl == nil {
		return errors.New("任务控制器不能为 nil")
	}
	if store == nil {
		return errors.New("配置存储不能为 nil")
	}
	if state == nil {
		return errors.New("链路复验需要共享的非标结果状态")
	}
	return newReallinkHandlers(ctrl, store, logs, logf, state).register(reg)
}

// register 把 reallink/start 注册到注册表。
//
// 处理器把连接级上下文透传给 handleStart，使启动前阶段（取目标快照、登记任务）
// 能被连接关闭或服务停机取消；已启动的复验任务不随连接取消（与官方/非标一致）。
func (h *reallinkHandlers) register(reg *Registry) error {
	handler := func(ctx context.Context, c *Client, env Envelope) error {
		if c != nil {
			ctx = c.Context()
		}
		return h.handleStart(ctx, env)
	}
	if err := reg.Register(TypeReallinkStart, handler); err != nil {
		return fmt.Errorf("注册 %s 处理器失败: %w", TypeReallinkStart, err)
	}
	return nil
}

// handleStart 处理 reallink/start：合并局部配置、校验后异步启动复验任务。
//
// 本函数运行在 WS 读循环内，必须尽快返回：只做 decode/merge/validate 与
// ctrl.AnyRunning() 判定，不做网络 I/O。解析/校验失败只写脱敏日志，不启动任务，
// 也不返回 system/error。busy 时写固定 warn 日志且不影响当前任务；starting 用
// 原子标记防止并发重复发起。真正的目标读取与任务登记交给 runStart goroutine。
func (h *reallinkHandlers) handleStart(ctx context.Context, env Envelope) error {
	payload, err := decodeReallinkPayload(env.Data)
	if err != nil {
		logHandlerError(h.logf, TypeReallinkStart, env.ID, err)
		return nil
	}
	cfg, err := mergeNSBConfig(h.store.Get(), payload.Config)
	if err != nil {
		logHandlerError(h.logf, TypeReallinkStart, env.ID, err)
		return nil
	}
	if err := config.Validate(cfg); err != nil {
		h.reportValidationError(err)
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	// 连接已关闭或服务停机：不再启动新任务。
	if ctx.Err() != nil {
		return nil
	}
	// 廉价 busy 判定必须在任何网络 I/O 之前，避免读循环被长时间占用。
	if h.ctrl.AnyRunning() {
		h.logs.Log(LogLevelWarn, reallinkLogScope, reallinkBusyMessage)
		return nil
	}
	if !h.starting.CompareAndSwap(false, true) {
		h.logs.Log(LogLevelWarn, reallinkLogScope, reallinkBusyMessage)
		return nil
	}
	go h.runStart(ctx, cfg)
	return nil
}

// runStart 在独立 goroutine 中读取最近非标结果并登记链路复验任务。
//
// 任务一旦启动即改用脱离连接的 context.Background() 作为父上下文：断线/刷新
// 不取消复验，重连由 task/query 恢复。探针域名经 config.ResolveRelinkHost 在启动前
// 解析为真实域名（auto/空串/旧字面内置均回退内置，自定义保留），不以空值拒绝启动；
// 最近非标结果为空时写固定 warn 日志且不启动。ctrl.Start 返回
// false（例如并发任务抢先启动）时按 busy 处理。无论何种路径都在 defer 中复位
// starting，并用 recover 捕获启动前 panic，仅写脱敏日志，避免 goroutine panic
// 打挂进程。
func (h *reallinkHandlers) runStart(connCtx context.Context, cfg config.File) {
	defer h.starting.Store(false)
	defer func() {
		if rec := recover(); rec != nil {
			h.logs.Log(LogLevelError, reallinkLogScope, reallinkStartFailedMessage)
			h.logf("WS reallink/start 启动 panic: %s", sanitizeLogField(fmt.Sprint(rec)))
		}
	}()

	// 启动前解析探针域名：绝不能把代号 auto 当作 SNI/Host 传给 reallink.Filter。
	host := config.ResolveRelinkHost(cfg.NSB.RelinkHost)
	// 取最近非标结果的内存快照；为空则无可复验目标。
	targets := h.state.last()
	if len(targets) == 0 {
		h.logs.Log(LogLevelWarn, reallinkLogScope, reallinkNoTargetMessage)
		return
	}
	// 启动前再次确认连接/服务仍有效（与 nsb_handlers.go 一致），避免停机后仍登记任务。
	if connCtx.Err() != nil {
		return
	}
	body := func(taskCtx context.Context, session *task.Session) {
		h.runReallinkTask(taskCtx, session, cfg, targets, host)
	}
	// 可选测试钩子：在真正登记任务前执行，供测试确定性阻塞启动阶段。
	if h.beforeStart != nil {
		h.beforeStart()
	}
	// 任务父 ctx 故意脱离连接：复验一旦开始就应继续，断线/刷新不取消。
	if !h.ctrl.Start(context.Background(), reallinkLabel, "reallink", reallinkStartParams(cfg, len(targets)), body) {
		h.logs.Log(LogLevelWarn, reallinkLogScope, reallinkBusyMessage)
	}
}

// runReallinkTask 是 reallink/start 的任务体；host 须为 runStart 已解析的真实探针域名。
//
// 调用注入的 filter（默认 reallink.Filter）对快照目标执行复验；进度按
// shouldReportProgress 降频经异步队列写入快照。取消直接返回，**不**更新状态或
// CSV（legacy 取消保留全部结果）；失败写固定文案与失败快照。成功路径按
// result_store.go 契约排序：先逐条入队并 drain reallink/result，drain 完成后再
// 复核取消（drain 期间被取消则不写状态/CSV），随后用保留项整体替换共享状态与
// 最近非标结果、重写/广播最近非标 CSV，最后写完成快照（含保留/剔除计数）。即
// 结果事件先于 CSV 事件、complete 最后，与 nsb/official 一致。
// 任务体内不调用任何会获取控制器锁的方法。
//
// 连续 429 提前停止（reallinkRateLimitTriggered）视为未完成：不广播
// reallink/result、不替换共享状态/CSV，只写固定限流日志与 phase=链路复验失败
// 的完成快照，避免前端把部分结果误当完整复验结果应用。
func (h *reallinkHandlers) runReallinkTask(ctx context.Context, session *task.Session, cfg config.File, targets []model.IPTestResult, host string) {
	enqueue, enqueueProgress, stop := startBroadcastQueue(ctx)
	defer stop()
	session.Update(func(s *task.Snapshot) {
		s.Phase = "复验准备"
		s.Message = reallinkPreparingMessage
		s.Total = len(targets)
	})
	opts := reallink.Options{
		Host:    host,
		Threads: reallinkThreads,
		Dialer:  h.dialerFor(cfg),
		OnProgress: func(done, total int) {
			if !shouldReportProgress(done, total) {
				return
			}
			enqueueProgress(func() {
				updateReallinkProgress(session, done, total)
			})
		},
	}
	res, err := h.filter(ctx, targets, opts)
	if ctx.Err() != nil {
		// 取消：不更新状态/CSV、不广播结果，避免前端半量替换。
		stop()
		return
	}
	if err != nil {
		stop()
		h.failReallink(session, err)
		return
	}
	if reallinkRateLimitTriggered(res) {
		// 连续限流提前停止视为未完成：不应用部分结果、不替换状态/CSV、不广播 result。
		stop()
		h.failReallinkRateLimited(session, len(targets), res)
		return
	}
	kept := res.Kept
	// 可选测试钩子：在结果入队前执行，供测试确定性触发 drain 期间取消。
	if h.afterFilter != nil {
		h.afterFilter()
	}
	// 仅在成功后逐条入队保留项结果；取消路径已提前返回。
	for i := range kept {
		r := kept[i]
		enqueue(func() {
			h.ctrl.broadcast(TypeReallinkResult, nsbResultPayload{Result: r.ToNSBMessage()})
		})
	}
	// 先 drain 已入队结果，满足 broadcastResultArtifact 的“stop() 之后”契约，保证
	// reallink/result 先于 CSV 事件。
	stop()
	// drain 期间可能被取消：此时不写 state/CSV，避免前端半量替换。
	if ctx.Err() != nil {
		return
	}
	// 取消窗口已关闭，再用保留项整体替换共享状态，保证后续基于最新保留项。
	h.state.set(kept)
	artifact := h.ctrl.results.setNSBResults(kept, cfg.Scan.Mode, cfg)
	broadcastResultArtifact(h.ctrl, artifact)
	h.finalizeReallink(session, len(targets), res)
}

// updateReallinkProgress 写复验进度快照（Phase/消息/进度）。
//
// 经异步队列调用、不持有扫描进度锁；只在本轮上报放行时执行。
func updateReallinkProgress(session *task.Session, done, total int) {
	session.Update(func(s *task.Snapshot) {
		s.Phase = "链路复验中"
		s.Message = fmt.Sprintf("已复验 %d/%d", done, total)
		s.Current = done
		s.Total = total
		s.Percent = percentOf(done, total)
		s.ScanTotal = total
	})
}

// finalizeReallink 写链路复验完成快照（保留/剔除计数与原因摘要）并经 system/log 广播。
//
// 原因计数来自 res.Failures，只输出安全分类标签（rate_limited/http_bad_status 等），
// 不含原始网络错误、域名、URL 或代理凭据；摘要按原因字典序稳定输出。
func (h *reallinkHandlers) finalizeReallink(session *task.Session, total int, res reallink.Result) {
	kept, removed := len(res.Kept), len(res.Removed)
	message := fmt.Sprintf(reallinkCompletedTemplate, kept, removed) + formatReallinkReasonSummary(res.Failures)
	session.Update(func(s *task.Snapshot) {
		s.Phase = "链路复验完成"
		s.Message = message
		s.Current = total
		s.Total = total
		s.Percent = percentOf(total, total)
		s.ResultCount = kept
		s.ScanTotal = total
		s.ScanSuccess = kept
		s.ScanFailed = removed
	})
	h.logs.Log(LogLevelInfo, reallinkLogScope, message)
}

// failReallink 记录复验失败并写固定失败快照（详情仅写服务端日志）。
func (h *reallinkHandlers) failReallink(session *task.Session, err error) {
	h.logs.Log(LogLevelError, reallinkLogScope, reallinkFailedMessage)
	h.logf("WS reallink/start 复验失败: %s", sanitizeLogField(err.Error()))
	session.Update(func(s *task.Snapshot) {
		s.Phase = "链路复验失败"
		s.Message = reallinkFailedMessage
	})
}

// failReallinkRateLimited 处理连续 429 提前停止：不应用部分结果，写固定限流日志与
// 失败快照（phase 仍为前端可识别的「链路复验失败」，outcome=complete）。
//
// 日志与快照文案只包含固定提示与安全计数（已复验/保留/剔除/限流次数及原因分类），
// 不包含原始错误或敏感地址信息。
func (h *reallinkHandlers) failReallinkRateLimited(session *task.Session, total int, res reallink.Result) {
	counts := summarizeReallinkResult(res, total)
	h.logs.Log(LogLevelWarn, reallinkLogScope, reallinkRateLimitLogMessage(counts))
	session.Update(func(s *task.Snapshot) {
		s.Phase = "链路复验失败"
		s.Message = reallinkRateLimitSnapshotMessage(counts)
		s.Current = counts.completed
		s.Total = total
		s.Percent = percentOf(counts.completed, total)
		s.ScanTotal = total
		s.ScanSuccess = counts.kept
		s.ScanFailed = counts.removed
	})
}

// reallinkRateLimitTriggered 判断复验结果是否触发限流提前停止。
//
// 仅以 RateLimited 为准：Filter 在连续 429 达到阈值时置位，而非连续（可能被
// 非 429 结果重置）的累计 RateLimitCount 即使达到阈值也不应误判为提前停止。
func reallinkRateLimitTriggered(res reallink.Result) bool {
	return res.RateLimited
}

// summarizeReallinkResult 汇总提前停止/完成时的安全计数与原因摘要。
func summarizeReallinkResult(res reallink.Result, total int) reallinkResultCounts {
	rateLimited := res.RateLimitCount
	if fromFailures := reallink.CountRateLimitedFailures(res.Failures); fromFailures > rateLimited {
		rateLimited = fromFailures
	}
	return reallinkResultCounts{
		completed:   len(res.Kept) + len(res.Removed),
		total:       total,
		kept:        len(res.Kept),
		removed:     len(res.Removed),
		rateLimited: rateLimited,
		reasons:     formatReallinkReasonSummary(res.Failures),
	}
}

// reallinkRateLimitLogMessage 构造限流提前停止的 system/log 固定安全文案。
func reallinkRateLimitLogMessage(counts reallinkResultCounts) string {
	return fmt.Sprintf(
		"检测到触发速率限制，请稍后重试或更换网络环境（已复验 %d/%d，保留 %d 个，剔除 %d 个，限流 %d 次）%s",
		counts.completed, counts.total, counts.kept, counts.removed, counts.rateLimited, counts.reasons,
	)
}

// reallinkRateLimitSnapshotMessage 构造限流提前停止的任务快照固定安全文案。
func reallinkRateLimitSnapshotMessage(counts reallinkResultCounts) string {
	return fmt.Sprintf(
		"链路复验触发速率限制，已停止，请稍后重试或更换网络环境（已复验 %d/%d，保留 %d 个，剔除 %d 个，限流 %d 次）%s",
		counts.completed, counts.total, counts.kept, counts.removed, counts.rateLimited, counts.reasons,
	)
}

// safeReallinkReason 将失败原因归一化为安全短标签，未知/异常值统一为 unknown。
//
// Failure.Reason 契约上应为 internal/reallink 定义的内部常量；此处仍做白名单字符
// 校验与长度限制，避免注入实现或未来新增值把非安全文本带入广播。
func safeReallinkReason(reason string) string {
	trimmed := strings.TrimSpace(reason)
	if trimmed == "" || len(trimmed) > 64 {
		return "unknown"
	}
	for _, r := range trimmed {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_' {
			return "unknown"
		}
	}
	return trimmed
}

// countReallinkReasons 按原因统计失败数，并按原因字典序稳定排序输出。
func countReallinkReasons(failures []reallink.Failure) []reallinkReasonCount {
	counts := make(map[string]int, len(failures))
	for _, failure := range failures {
		counts[safeReallinkReason(failure.Reason)]++
	}
	if len(counts) == 0 {
		return nil
	}
	keys := make([]string, 0, len(counts))
	for key := range counts {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]reallinkReasonCount, 0, len(keys))
	for _, key := range keys {
		out = append(out, reallinkReasonCount{reason: key, count: counts[key]})
	}
	return out
}

// formatReallinkReasonSummary 返回括号包裹的稳定原因计数摘要；无失败时返回空串。
func formatReallinkReasonSummary(failures []reallink.Failure) string {
	counts := countReallinkReasons(failures)
	if len(counts) == 0 {
		return ""
	}
	parts := make([]string, 0, len(counts))
	for _, item := range counts {
		parts = append(parts, fmt.Sprintf("%s %d", item.reason, item.count))
	}
	return "（" + strings.Join(parts, "，") + "）"
}

// reportValidationError 写配置校验失败日志（system/log error + 脱敏内部日志）。
func (h *reallinkHandlers) reportValidationError(err error) {
	h.logs.Log(LogLevelError, reallinkLogScope, reallinkValidateMessage)
	h.logf("WS reallink 参数校验失败: %s", sanitizeLogField(err.Error()))
}

// decodeReallinkPayload 解析 reallink/start 的请求负载。
//
// 负载形状与 nsb/start 一致（`{config?: Partial<ConfigFile>}`，不含 targets），
// 复用非标负载结构与解析逻辑；缺失/null 合法，非法 JSON 或结构不匹配返回错误。
func decodeReallinkPayload(raw json.RawMessage) (nsbRequestPayload, error) {
	payload, err := decodeNSBPayload(raw)
	if err != nil {
		return nsbRequestPayload{}, fmt.Errorf("解析链路复验请求负载失败: %w", err)
	}
	return payload, nil
}

// reallinkStartParams 构造链路复验任务的快照参数（不含 targets 明细与敏感字段）。
//
// host 使用解析后的真实探针域名（不展示代号 auto）；threads 固定为 reallinkThreads
// （10），与 Options.Threads 及 V1 对齐，不读取 cfg.NSB.Threads。
func reallinkStartParams(cfg config.File, targetCount int) map[string]any {
	return map[string]any{
		"host":     config.ResolveRelinkHost(cfg.NSB.RelinkHost),
		"threads":  reallinkThreads,
		"targets":  targetCount,
		"scanMode": cfg.Scan.Mode,
	}
}
