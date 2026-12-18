package ws

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/netx"
	"github.com/PoemMisty/CFData-WEB/internal/speed"
	"github.com/PoemMisty/CFData-WEB/internal/task"
)

// speed/ 命名空间的消息类型常量，取值与前端 `web/src/lib/ws/protocol.ts` 一致。
const (
	// TypeSpeedStart 是启动单点测速的上行请求。
	TypeSpeedStart = "speed/start"
	// TypeSpeedBatch 是启动批量测速的上行请求。
	TypeSpeedBatch = "speed/batch"
	// TypeSpeedProgress 是测速任务进度下行事件，负载为 {snapshot}。
	TypeSpeedProgress = "speed/progress"
	// TypeSpeedResult 是单条测速结果下行事件，负载为 {result}。
	TypeSpeedResult = "speed/result"
	// TypeSpeedComplete 是测速任务结束下行事件，负载同 TaskEndedPayload。
	TypeSpeedComplete = "speed/complete"
	// TypeSpeedURLStatus 是测速地址可用性快照下行事件（连接后两阶段主动下发）。
	TypeSpeedURLStatus = "speed/url_status"
)

// speed 处理器使用的模式取值。任务模式恒为 "speed"，该取值仅用于选择配置分节。
const (
	// speedModeOfficial 表示使用 official.speed 分节。
	speedModeOfficial = "official"
	// speedModeNSB 表示使用 nsb.speed 分节。
	speedModeNSB = "nsb"
)

// speed 处理器使用的固定面向用户文案。
//
// 业务失败只写 system/log 与任务快照，不返回 system/error；固定文案不含路径、
// 令牌或原始网络错误，细节仅经 logf 脱敏后写服务端日志。
const (
	speedStartLabel         = "测速"
	speedBusyMessage        = "已有任务在运行，测速未启动"
	speedModeMessage        = "测速模式非法，测速未启动"
	speedKindMessage        = "测速类型非法，测速未启动"
	speedTargetMessage      = "测速目标无效，测速未启动"
	speedEmptyTargetsMsg    = "没有可测速的目标，测速未启动"
	speedLimitDisabledMsg   = "测速数量上限未启用，测速未启动"
	speedStartFailedMessage = "测速失败，请查看服务端日志"
	speedBatchFailedMsg     = "批量测速失败，请查看服务端日志"
	// speedRateLimitMessage 是官方批量测速触发连续 429 时的 V1 同款日志/提示文案。
	speedRateLimitMessage = "检测到触发速率限制，请稍后重试或更换网络环境"
)

// official 测速参数（对齐 legacy official runWindowedSpeedTest）。
//
// 仅 mode==official 应用；nsb 保持零值走 internal/speed 默认（Window 10s、
// Timeout=Window+5s、MaxBytes 200MiB、无 Pause/连续 429 停止）。
// MaxBytes=-1 表示不限。
const (
	// officialSpeedWindow 是官方测速读取窗口。
	officialSpeedWindow = 6 * time.Second
	// officialSpeedTimeout 是官方测速整体超时（legacy 显式 15s，避免默认
	// Window+5s=11s 提前判失败）。
	officialSpeedTimeout = 15 * time.Second
	// officialSpeedPause 是官方批量单线程逐次暂停。
	officialSpeedPause = 1200 * time.Millisecond
	// officialMaxConsecutiveRateLimited 是官方批量连续 429 停止阈值。
	officialMaxConsecutiveRateLimited = 3
)

// speedStartRequest 是 speed/start 的请求负载。
type speedStartRequest struct {
	// IP 是待测目标 IP。
	IP string `json:"ip"`
	// Port 是待测目标端口。
	Port int `json:"port"`
	// URL 是可选测速地址；为空时回退所选分节的 Speed.URL。
	URL string `json:"url"`
	// Mode 是可选配置分节选择：official（缺省）或 nsb。
	Mode string `json:"mode"`
	// TLS 是可选 TLS 开关覆盖（仅 nsb 生效；未传回退 cfg.NSB.TLS；official 忽略）。
	TLS *bool `json:"tls,omitempty"`
}

// speedBatchRequest 是 speed/batch 的请求负载。
type speedBatchRequest struct {
	// Targets 是待测目标列表。
	Targets []speedTarget `json:"targets"`
	// URL 是可选测速地址；为空时回退所选分节的 Speed.URL。
	URL string `json:"url"`
	// Mode 是可选配置分节选择：official（缺省）或 nsb。
	Mode string `json:"mode"`
	// Kind 是测速类型：all（缺省）/continue/dc，用于快照 params.kind 与前端结束语义。
	Kind string `json:"kind"`
	// TLS 是可选 TLS 开关覆盖（仅 nsb 生效；未传回退 cfg.NSB.TLS；official 忽略）。
	TLS *bool `json:"tls,omitempty"`
}

// speedTarget 是批量测速的单个目标。
type speedTarget struct {
	// IP 是待测目标 IP。
	IP string `json:"ip"`
	// Port 是待测目标端口。
	Port int `json:"port"`
}

// speedStats 汇总一次测速任务的计数，所有读写经互斥锁保护。
//
// 回调可能并发（RunBatch 的 OnProgress/OnResult 在收集器锁内串行，但单点路径
// 与未来扩展仍可能并发），因此计数独立加锁；调用方在锁外再做 Session.Update/
// 广播，避免长时间持锁。
type speedStats struct {
	// mu 保护全部计数字段。
	mu sync.Mutex
	// done 是已完成数量。
	done int
	// total 是总量。
	total int
	// success 是测速成功数量。
	success int
	// failed 是测速失败数量。
	failed int
	// qualified 是达到阈值数量。
	qualified int
}

// speedCounts 是一次计数快照，供锁外构造快照使用。
type speedCounts struct {
	// done 是已完成数量。
	done int
	// total 是总量。
	total int
	// success 是测速成功数量。
	success int
	// failed 是测速失败数量。
	failed int
	// qualified 是达到阈值数量。
	qualified int
}

// setProgress 记录进度完成数与总量。
func (s *speedStats) setProgress(done, total int) {
	s.mu.Lock()
	s.done, s.total = done, total
	s.mu.Unlock()
}

// add 记录一条测速结果：仅已测项计入成功/失败/合格；未测项（取消/未派发）忽略。
func (s *speedStats) add(m speed.Measurement) {
	s.mu.Lock()
	if !m.Tested {
		s.mu.Unlock()
		return
	}
	if m.Failure == nil {
		s.success++
	} else {
		s.failed++
	}
	if m.Qualified {
		s.qualified++
	}
	s.mu.Unlock()
}

// counts 返回当前计数快照。
func (s *speedStats) counts() speedCounts {
	s.mu.Lock()
	defer s.mu.Unlock()
	return speedCounts{
		done:      s.done,
		total:     s.total,
		success:   s.success,
		failed:    s.failed,
		qualified: s.qualified,
	}
}

// speedHandlers 是 speed/ 处理器的实例级状态与可注入依赖。
//
// 所有字段均属于单个注册实例，无包级可变状态；measure/runBatch/dialerFor 为测试
// seam，默认指向真实实现。测试可替换为 fake，从而在不触网、不 sleep 的前提下
// 确定性地触发回调与返回。
type speedHandlers struct {
	// ctrl 是全局任务控制器。
	ctrl *TaskController
	// store 是实例级配置存储，读取当前配置基线。
	store *config.Store
	// logs 是系统日志总线，业务失败/忙碌提示经此下发。
	logs *LogHub
	// logf 是服务端内部日志回调，已脱敏；默认 no-op。
	logf func(string, ...any)
	// measure 执行单点测速；默认 speed.Measure。
	measure func(context.Context, speed.Options) (speed.Measurement, error)
	// runBatch 执行批量测速；默认 speed.RunBatch。
	runBatch func(context.Context, speed.BatchOptions) (speed.BatchResult, error)
	// dialerFor 构造拨号器；默认 runtime.go 的 dialerFor。
	dialerFor func(config.File) *netx.Dialer
	// selector 是测速地址可用性探测与自动选源持有者；实例级，无包级可变状态。
	// 由 RegisterSpeedHandlersWithSelector 注入以便与连接后下发共享同一实例。
	selector *speed.Selector
}

// newSpeedHandlers 构造测速处理器实例并填充真实实现。
func newSpeedHandlers(ctrl *TaskController, store *config.Store, logs *LogHub, logf func(string, ...any)) *speedHandlers {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &speedHandlers{
		ctrl:      ctrl,
		store:     store,
		logs:      logs,
		logf:      logf,
		measure:   speed.Measure,
		runBatch:  speed.RunBatch,
		dialerFor: dialerFor,
		// 默认 Selector 不做探测（clientFor 为 nil 时仅 Resolve 到内置源 OKLURL）；需要
		// 探测时由装配层经 WithSelector 注入管理面代理客户端构造的选择器。
		selector: speed.NewSelector(nil),
	}
}

// withSelector 替换处理器使用的测速地址选择器；selector 为 nil 时保持默认。
//
// 装配层通过它与连接后主动下发共享同一 Selector 实例，保证 action 时的自动选源
// 结果与下发状态一致。
func (h *speedHandlers) withSelector(selector *speed.Selector) *speedHandlers {
	if selector != nil {
		h.selector = selector
	}
	return h
}

// RegisterSpeedHandlers 注册 speed/ 命名空间的单点与批量测速处理器。
//
// 参数：
//   - reg：目标注册表，必须非 nil；
//   - ctrl：全局任务控制器，必须非 nil；
//   - store：实例级配置存储，必须非 nil，用于读取官方/非标测速分节；
//   - logs：系统日志总线，可为 nil（nil 时安全 no-op）；
//   - logf：可选服务端日志回调；nil 时静默。
//
// 注册 speed/start、speed/batch 两个上行请求处理器；speed/progress、speed/result、
// speed/complete 由任务控制器或处理器作为空 id 广播下发。任一类型重复注册或参数
// 非法时返回错误，已注册处理器不回滚。
func RegisterSpeedHandlers(reg *Registry, ctrl *TaskController, store *config.Store, logs *LogHub, logf func(string, ...any)) error {
	return RegisterSpeedHandlersWithSelector(reg, ctrl, store, logs, logf, nil)
}

// RegisterSpeedHandlersWithSelector 是 RegisterSpeedHandlers 的带选择器版本。
//
// selector 为 nil 时使用不做探测的默认选择器（仅 Resolve 到内置源 OKLURL）。装配层传入
// 与 `SpeedURLStatusSender` 相同的实例，使 action 时自动选源与连接后下发状态一致。
// 参数与错误语义同 RegisterSpeedHandlers。
func RegisterSpeedHandlersWithSelector(
	reg *Registry,
	ctrl *TaskController,
	store *config.Store,
	logs *LogHub,
	logf func(string, ...any),
	selector *speed.Selector,
) error {
	if reg == nil {
		return errors.New("测速处理器注册表不能为 nil")
	}
	if ctrl == nil {
		return errors.New("任务控制器不能为 nil")
	}
	if store == nil {
		return errors.New("配置存储不能为 nil")
	}
	return newSpeedHandlers(ctrl, store, logs, logf).withSelector(selector).register(reg)
}

// register 把 speed/start 与 speed/batch 注册到注册表。
func (h *speedHandlers) register(reg *Registry) error {
	handlers := []struct {
		typ     string
		handler Handler
	}{
		{TypeSpeedStart, func(_ context.Context, _ *Client, env Envelope) error {
			return h.handleStart(env)
		}},
		{TypeSpeedBatch, func(_ context.Context, _ *Client, env Envelope) error {
			return h.handleBatch(env)
		}},
	}
	for _, item := range handlers {
		if err := reg.Register(item.typ, item.handler); err != nil {
			return fmt.Errorf("注册 %s 处理器失败: %w", item.typ, err)
		}
	}
	return nil
}

// speedSingleRequest 是单点测速任务体的入参，收敛避免过长位置参数链。
type speedSingleRequest struct {
	// cfg 是任务启动时的配置快照。
	cfg config.File
	// mode 是选中的配置分节（official/nsb）。
	mode string
	// ip 是去空白后的目标 IP。
	ip string
	// port 是目标端口。
	port int
	// url 是请求携带的测速地址（可空，空时回退分节地址）。
	url string
	// tls 是请求携带的 TLS 覆盖（可选，仅 nsb 生效；nil 表示未传）。
	tls *bool
}

// handleStart 处理 speed/start：校验目标与模式后启动单点测速任务。
//
// 解析/校验失败只写固定日志并返回，不启动任务，也不返回 system/error。任务成功
// 启动后立即返回（fire-and-forget）；busy 时写固定 warn 日志且不影响当前任务。
func (h *speedHandlers) handleStart(env Envelope) error {
	var req speedStartRequest
	if err := decodeSpeedPayload(env.Data, &req); err != nil {
		logHandlerError(h.logf, TypeSpeedStart, env.ID, err)
		return nil
	}
	mode, ok := resolveSpeedMode(req.Mode)
	if !ok {
		h.logs.Log(LogLevelWarn, "speed", speedModeMessage)
		return nil
	}
	ip, ok := validSpeedTarget(req.IP, req.Port)
	if !ok {
		h.logs.Log(LogLevelWarn, "speed", speedTargetMessage)
		return nil
	}
	cfg := h.store.Get()
	request := speedSingleRequest{cfg: cfg, mode: mode, ip: ip, port: req.Port, url: req.URL, tls: req.TLS}
	body := func(ctx context.Context, session *task.Session) {
		h.runSingleTask(ctx, session, request)
	}
	params := speedStartParams(mode, ip, req.Port)
	if !h.ctrl.Start(context.Background(), speedStartLabel, "speed", params, body) {
		h.logs.Log(LogLevelWarn, "speed", speedBusyMessage)
	}
	return nil
}

// handleBatch 处理 speed/batch：过滤非法目标、校验模式/上限后启动批量测速任务。
//
// 非法 JSON、非法模式、过滤后无目标或 limit<=0 时只写固定日志且不启动任务；
// busy 时写固定 warn 日志且不影响当前任务。所有路径恒返回 nil。
func (h *speedHandlers) handleBatch(env Envelope) error {
	var req speedBatchRequest
	if err := decodeSpeedPayload(env.Data, &req); err != nil {
		logHandlerError(h.logf, TypeSpeedBatch, env.ID, err)
		return nil
	}
	mode, ok := resolveSpeedMode(req.Mode)
	if !ok {
		h.logs.Log(LogLevelWarn, "speed", speedModeMessage)
		return nil
	}
	kind, ok := resolveSpeedKind(req.Kind)
	if !ok {
		h.logs.Log(LogLevelWarn, "speed", speedKindMessage)
		return nil
	}
	items := filterSpeedTargets(req.Targets)
	if len(items) == 0 {
		h.logs.Log(LogLevelWarn, "speed", speedEmptyTargetsMsg)
		return nil
	}
	cfg := h.store.Get()
	section := speedSection(cfg, mode)
	if section.Limit <= 0 {
		h.logs.Log(LogLevelWarn, "speed", speedLimitDisabledMsg)
		return nil
	}
	applyBatchTLS(items, cfg, mode, req.TLS)
	body := func(ctx context.Context, session *task.Session) {
		h.runBatchTask(ctx, session, cfg, mode, items, req.URL)
	}
	params := speedBatchParams(mode, kind, len(items))
	if !h.ctrl.Start(context.Background(), speedStartLabel, "speed", params, body) {
		h.logs.Log(LogLevelWarn, "speed", speedBusyMessage)
	}
	return nil
}

// runSingleTask 是 speed/start 的任务体。
//
// 先写“测速中”快照，构造测速参数后调用 measure。取消直接返回；measure 参数错误
// （err!=nil）写固定失败日志与失败快照；否则统计并把结果异步入队广播，最后在
// stop 之后写权威完成快照。失败但已测（Measurement.Failure 非空）仍算一次已测，
// speed 文本取 Measurement.Text。official 分节按 legacy 设置窗口/超时/不限字节，
// nsb 保持零值走 internal/speed 默认。
func (h *speedHandlers) runSingleTask(ctx context.Context, session *task.Session, req speedSingleRequest) {
	stats := &speedStats{}
	enqueue, _, stop := startBroadcastQueue(ctx)
	defer stop()
	session.Update(func(s *task.Snapshot) {
		s.Phase = "测速中"
		s.Message = "正在测速"
	})
	section := speedSection(req.cfg, req.mode)
	opts := speed.Options{
		IP:        req.ip,
		Port:      req.port,
		URL:       h.resolveSpeedURL(req.cfg, speedFallbackURL(req.url, section.URL)),
		EnableTLS: speedSingleTLS(req.cfg, req.mode, req.port, req.tls),
		Dialer:    h.dialerFor(req.cfg),
	}
	if req.mode == speedModeOfficial {
		opts.Window = officialSpeedWindow
		opts.Timeout = officialSpeedTimeout
		opts.MaxBytes = -1
	}
	measurement, err := h.measure(ctx, opts)
	if ctx.Err() != nil {
		stop()
		return
	}
	if err != nil {
		stop()
		h.failSpeed(session, TypeSpeedStart, speedStartFailedMessage, err)
		return
	}
	stats.setProgress(1, 1)
	stats.add(measurement)
	if measurement.Tested {
		enqueue(func() {
			h.ctrl.broadcast(TypeSpeedResult, testResultPayload{Result: speedResultDTO(measurement)})
		})
	}
	// 先入队结果再 stop drain，保证结果先于最终快照/complete。
	stop()
	finalizeSpeedSingle(session, measurement, stats.counts())
	// 仅已测结果才合并重写 CSV；未测速（如网络/协议失败写入 Measurement.Failure）
	// 保持上一份成功 CSV 不变且不广播。
	if measurement.Tested {
		h.mergeSpeedResult(req.cfg, req.mode, []speed.Measurement{measurement})
	}
}

// runBatchTask 是 speed/batch 的任务体。
//
// 调用 runBatch 并把已测结果异步入队广播为 speed/result；进度按
// shouldReportProgress 降频写入快照（进度可丢、结果不可丢）。取消直接返回，
// err!=nil 写固定失败日志与失败快照，成功在 stop drain 后写权威完成快照。
func (h *speedHandlers) runBatchTask(ctx context.Context, session *task.Session, cfg config.File, mode string, items []speed.Item, payloadURL string) {
	stats := &speedStats{}
	enqueue, enqueueProgress, stop := startBroadcastQueue(ctx)
	defer stop()
	session.Update(func(s *task.Snapshot) {
		s.Phase = "测速中"
		s.Message = "正在批量测速"
	})
	section := speedSection(cfg, mode)
	opts := speed.BatchOptions{
		Items:     items,
		URL:       h.resolveSpeedURL(cfg, speedFallbackURL(payloadURL, section.URL)),
		EnableTLS: speedBatchTLS(cfg, mode, nil),
		Threads:   section.Threads,
		MinMB:     section.MinMB,
		Limit:     section.Limit,
		Dialer:    h.dialerFor(cfg),
		OnProgress: func(done, _ int) {
			stats.setProgress(done, len(items))
			if !shouldReportProgress(done, len(items)) {
				return
			}
			// 捕获当前计数快照后入队，避免异步执行时读到更晚的计数。
			counts := stats.counts()
			enqueueProgress(func() {
				updateSpeedProgress(session, counts, done, len(items))
			})
		},
		OnResult: func(m speed.Measurement) {
			stats.add(m)
			if !m.Tested {
				return
			}
			enqueue(func() {
				h.ctrl.broadcast(TypeSpeedResult, testResultPayload{Result: speedResultDTO(m)})
			})
		},
	}
	if mode == speedModeOfficial {
		opts.Window = officialSpeedWindow
		opts.Timeout = officialSpeedTimeout
		opts.MaxBytes = -1
		opts.Pause = officialSpeedPause
		opts.MaxConsecutiveRateLimited = officialMaxConsecutiveRateLimited
	}
	batch, err := h.runBatch(ctx, opts)
	stop()
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		h.failSpeed(session, TypeSpeedBatch, speedBatchFailedMsg, err)
		return
	}
	if batch.RateLimited {
		h.logs.Log(LogLevelWarn, "speed", speedRateLimitMessage)
	}
	finalizeSpeedBatch(session, len(items), stats.counts(), batch.RateLimited)
	h.mergeSpeedResult(cfg, mode, batch.Measurements)
}

// updateSpeedProgress 写批量测速进度快照（Phase/进度与累计计数）。
//
// counts 由 OnProgress 入队前捕获；合格数统一取 counts.qualified，与 success/
// failed 同步滞后，避免出现“0 成功却有 1 合格”的同屏矛盾。最终快照仍以 stop
// 后的权威计数为准。
func updateSpeedProgress(session *task.Session, counts speedCounts, done, total int) {
	percent := percentOf(done, total)
	session.Update(func(s *task.Snapshot) {
		s.Phase = "测速中"
		s.Message = fmt.Sprintf("已测速 %d/%d", done, total)
		s.Current = done
		s.Total = total
		s.Percent = percent
		s.SpeedTotal = total
		s.SpeedCount = done
		s.SpeedSuccess = counts.success
		s.SpeedFailed = counts.failed
		s.SpeedQualified = counts.qualified
	})
}

// finalizeSpeedSingle 写单点测速完成快照（权威计数）。
//
// 成功（无 Failure 且已测）的 Message 含速率文本；失败/未测只写固定提示，避免把
// 内部错误拼进展示消息。
func finalizeSpeedSingle(session *task.Session, m speed.Measurement, counts speedCounts) {
	message := "测速完成，测速失败"
	if m.Failure == nil && m.Tested {
		message = fmt.Sprintf("测速完成，速度 %s", m.Text)
	}
	session.Update(func(s *task.Snapshot) {
		s.Phase = "测速完成"
		s.Message = message
		s.Current = 1
		s.Total = 1
		s.Percent = 100
		s.SpeedTotal = 1
		s.SpeedCount = 1
		s.SpeedSuccess = counts.success
		s.SpeedFailed = counts.failed
		s.SpeedQualified = counts.qualified
	})
}

// finalizeSpeedBatch 写批量测速完成快照。
//
// SpeedCount/SpeedTotal 恒为待测目标数（含未测项），成功/失败/合格数取已测计数；
// 未测项（限速提前停止或取消）不计入成功或失败。rateLimited=true 时写入
// snapshot.rateLimited（结束负载由任务控制器回填同名字段），并在 message 追加 V1
// 限流提示；phase 仍为「测速完成」，不按网络测速失败处理。
func finalizeSpeedBatch(session *task.Session, total int, counts speedCounts, rateLimited bool) {
	message := fmt.Sprintf("批量测速完成，成功 %d 个", counts.success)
	if rateLimited {
		message = fmt.Sprintf("批量测速完成，成功 %d 个；%s", counts.success, speedRateLimitMessage)
	}
	session.Update(func(s *task.Snapshot) {
		s.Phase = "测速完成"
		s.Message = message
		s.RateLimited = rateLimited
		s.Current = total
		s.Total = total
		s.Percent = percentOf(total, total)
		s.SpeedTotal = total
		s.SpeedCount = total
		s.SpeedSuccess = counts.success
		s.SpeedFailed = counts.failed
		s.SpeedQualified = counts.qualified
	})
}

// mergeSpeedResult 在测速成功后把结果合并进最近结果 CSV 并广播。
//
// 官方模式只在存在详细测试结果时重写（无测试时保持扫描 CSV，返回 ok=false 且
// 不广播）；非标模式在无内存结果时同样跳过（即便有已测项也无法追加，保持上一份
// CSV，不广播），否则重写。调用方已保证任务 err==nil 且 ctx 未取消，取消或失败
// 不会走到这里。单点调用方已过滤未测速（Tested=false）测量，故不会因单点失败改写
// 上一份 CSV；批量仍可能传入含未测项的测量，由 resultStore 跳过未测项后整体重写状态。
// artifact 写盘/合并细节由 resultStore 负责。
func (h *speedHandlers) mergeSpeedResult(cfg config.File, mode string, measurements []speed.Measurement) {
	if mode == speedModeNSB {
		// 无内存结果时 mergeNSBSpeed 返回 false（即便有已测项也无法追加），保持上一份 CSV 不变。
		if artifact, ok := h.ctrl.results.mergeNSBSpeed(measurements, cfg); ok {
			broadcastResultArtifact(h.ctrl, artifact)
		}
		return
	}
	if artifact, ok := h.ctrl.results.mergeOfficialSpeed(measurements, cfg); ok {
		broadcastResultArtifact(h.ctrl, artifact)
	}
}

// failSpeed 写固定失败日志与失败快照，原文经脱敏后仅写服务端日志。
func (h *speedHandlers) failSpeed(session *task.Session, typ, message string, err error) {
	h.logs.Log(LogLevelError, "speed", message)
	h.logf("WS %s 失败: %s", sanitizeLogField(typ), sanitizeLogField(err.Error()))
	session.Update(func(s *task.Snapshot) {
		s.Phase = "测速失败"
		s.Message = message
	})
}

// speedSection 返回模式对应的测速配置分节。
func speedSection(cfg config.File, mode string) config.Speed {
	if mode == speedModeNSB {
		return cfg.NSB.Speed
	}
	return cfg.Official.Speed
}

// resolveSpeedMode 解析可选 mode：空串缺省为 official，仅 official/nsb 合法。
//
// 返回解析后的模式与是否合法；非法值由调用方写固定日志且不启动任务。
func resolveSpeedMode(raw string) (string, bool) {
	switch strings.TrimSpace(raw) {
	case "":
		return speedModeOfficial, true
	case speedModeOfficial:
		return speedModeOfficial, true
	case speedModeNSB:
		return speedModeNSB, true
	default:
		return "", false
	}
}

// speedFallbackURL 优先使用请求 URL，空串回退配置分节 URL。
//
// 返回值随后交 resolveSpeedURL 经 Selector 解析：非 auto 原样、auto/空值取自动选源。
func speedFallbackURL(payloadURL, sectionURL string) string {
	if value := strings.TrimSpace(payloadURL); value != "" {
		return value
	}
	return sectionURL
}

// resolveSpeedURL 经实例选择器把测速地址解析为实际使用地址。
//
// 非 auto/空值原样返回（显式地址不被改写）；auto/空值返回当前可用性自动选源结果。
// extras 仅用于状态展示，不参与自动选源。动作期不做探测，避免阻塞读循环。
func (h *speedHandlers) resolveSpeedURL(cfg config.File, raw string) string {
	return h.selector.Resolve(raw, speedURLExtrasFromConfig(cfg))
}

// speedURLExtrasFromConfig 收集官方/非标分节中非 auto、非空的自定义测速地址。
//
// 仅用于 `speed/url_status` 的展示（标记未测），不参与自动选源。
func speedURLExtrasFromConfig(cfg config.File) []string {
	var extras []string
	for _, raw := range []string{cfg.Official.Speed.URL, cfg.NSB.Speed.URL} {
		value := strings.TrimSpace(raw)
		if value == "" || speed.IsAutoURL(value) {
			continue
		}
		extras = append(extras, value)
	}
	return extras
}

// speedNSBTLS 返回非标测速的 TLS 选择：请求显式覆盖优先，否则回退配置。
func speedNSBTLS(cfg config.File, override *bool) bool {
	if override != nil {
		return *override
	}
	return cfg.NSB.TLS
}

// speedSingleTLS 返回单点测速的 TLS 选择。
//
// 对齐需求：官方忽略请求 TLS，按目标端口经 netx.IsTLSPort 判断；非标使用请求
// 显式 TLS 覆盖，未传时回退 nsb.tls。
func speedSingleTLS(cfg config.File, mode string, port int, override *bool) bool {
	if mode == speedModeNSB {
		return speedNSBTLS(cfg, override)
	}
	return netx.IsTLSPort(port)
}

// speedBatchTLS 返回批量测速的默认 TLS 选择（仅在目标未携带逐项覆盖时生效）。
//
// 官方保持按配置 official.port 判定作为兜底（WS 路径随后为每个目标写入逐项覆盖）；
// 非标使用请求显式 TLS 覆盖或回退 nsb.tls。
func speedBatchTLS(cfg config.File, mode string, override *bool) bool {
	if mode == speedModeNSB {
		return speedNSBTLS(cfg, override)
	}
	return netx.IsTLSPort(cfg.Official.Port)
}

// applyBatchTLS 为批量测速的每个目标写入逐目标 TLS 覆盖。
//
// 官方按每个目标自身端口经 netx.IsTLSPort 判定，支持同一批次混合 HTTPS/HTTP
// 端口；非标统一使用请求 TLS（未传回退 nsb.tls），目标端口不参与判定。
func applyBatchTLS(items []speed.Item, cfg config.File, mode string, override *bool) {
	for i := range items {
		value := netx.IsTLSPort(items[i].Port)
		if mode == speedModeNSB {
			value = speedNSBTLS(cfg, override)
		}
		tls := value
		items[i].TLS = &tls
	}
}

// resolveSpeedKind 解析批量测速类型：空串缺省为 all，仅 all/continue/dc 合法。
//
// 返回解析后的类型与是否合法；非法值由调用方写固定日志且不启动任务。
func resolveSpeedKind(raw string) (string, bool) {
	switch strings.TrimSpace(raw) {
	case "":
		return "all", true
	case "all":
		return "all", true
	case "continue":
		return "continue", true
	case "dc":
		return "dc", true
	default:
		return "", false
	}
}

// validSpeedTarget 规范化并校验单个测速目标，返回去空白后的 IP 与是否有效。
func validSpeedTarget(ip string, port int) (string, bool) {
	trimmed := strings.TrimSpace(ip)
	if trimmed == "" || port < 1 || port > 65535 {
		return "", false
	}
	return trimmed, true
}

// filterSpeedTargets 过滤非法目标并按输入顺序构造测速条目。
//
// 单个非法目标只被跳过（不影响其余目标）；空 IP 或端口越界均视为非法。
func filterSpeedTargets(targets []speedTarget) []speed.Item {
	items := make([]speed.Item, 0, len(targets))
	for _, target := range targets {
		ip, ok := validSpeedTarget(target.IP, target.Port)
		if !ok {
			continue
		}
		items = append(items, speed.Item{IP: ip, Port: target.Port})
	}
	return items
}

// speedResultDTO 把测速结果映射为复用的 testResultDTO。
//
// 仅 IP/Port/Speed 有值，其余字段保持零值；前端 appendSpeed 只按 ip:port 合并
// speed。禁止直接序列化 model。
func speedResultDTO(m speed.Measurement) testResultDTO {
	return testResultDTO{IP: m.IP, Port: m.Port, Speed: m.Text}
}

// decodeSpeedPayload 解析 speed 请求负载。
//
// 缺失或 JSON null 视为空负载；非法 JSON 或结构不匹配返回错误，调用方只记日志
// 且不启动任务。
func decodeSpeedPayload(raw json.RawMessage, out any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if err := json.Unmarshal(trimmed, out); err != nil {
		return fmt.Errorf("解析测速请求负载失败: %w", err)
	}
	return nil
}

// speedStartParams 构造单点测速任务的快照参数（不含敏感字段）。
//
// 键名用 "section" 而非 "mode"，避免与 task.Snapshot.Mode（恒为 "speed"）同名
// 不同义；值仍为 official/nsb。
func speedStartParams(mode, ip string, port int) map[string]any {
	return map[string]any{"section": mode, "ip": ip, "port": port, "kind": "single"}
}

// speedBatchParams 构造批量测速任务的快照参数（分节、类型与目标数）。
//
// 键名用 "section" 的原因同 speedStartParams；kind 取值 all/continue/dc，前端据此
// 判断是否属于“一键测速”并决定全失败时是否清空结果。
func speedBatchParams(mode, kind string, count int) map[string]any {
	return map[string]any{"section": mode, "targets": count, "kind": kind}
}
