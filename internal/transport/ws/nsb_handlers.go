package ws

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/geo"
	"github.com/PoemMisty/CFData-WEB/internal/model"
	"github.com/PoemMisty/CFData-WEB/internal/netx"
	"github.com/PoemMisty/CFData-WEB/internal/proxycfg"
	"github.com/PoemMisty/CFData-WEB/internal/runtimepath"
	"github.com/PoemMisty/CFData-WEB/internal/scan"
	"github.com/PoemMisty/CFData-WEB/internal/task"
)

// nsb/ 命名空间的消息类型常量，取值与前端 `web/src/lib/ws/protocol.ts` 一致。
const (
	// TypeNSBStart 是启动非标扫描的上行请求。
	TypeNSBStart = "nsb/start"
	// TypeNSBProgress 是非标任务进度下行事件，由任务控制器按 mode=nsb 广播。
	TypeNSBProgress = "nsb/progress"
	// TypeNSBResult 是非标扫描命中结果下行事件，负载为 {result}。
	TypeNSBResult = "nsb/result"
	// TypeNSBCSVHeader 是后端最近结果 CSV 表头下行事件（官方/非标通用）。
	TypeNSBCSVHeader = "nsb/csv_header"
	// TypeNSBCSVComplete 是后端最近结果 CSV 完成下行事件（官方/非标通用）。
	TypeNSBCSVComplete = "nsb/csv_complete"
	// TypeNSBComplete 是非标任务结束下行事件，由任务控制器按 mode=nsb 广播。
	TypeNSBComplete = "nsb/complete"
	// TypeNSBStartFailed 是 nsb/start 启动前失败的固定安全提示下行事件。
	//
	// 仅覆盖加载/解析/校验/忙碌等启动前失败，不修改任务快照、历史或进度；
	// 前端据此复位开始按钮 pending 并以 data.message 提示，避免加载超过原有
	// 10s 等待时误报“请求超时”后任务又继续。
	TypeNSBStartFailed = "nsb/start_failed"
)

// nsb 处理器使用的固定面向用户文案。
//
// 业务失败只写 system/log（及启动前 nsb/start_failed 安全提示），不返回
// system/error；固定文案不含路径、URL、令牌或原始网络错误，细节仅经 logf
// 脱敏后写服务端日志。
const (
	nsbStartLabel            = "非标优选扫描"
	nsbBusyMessage           = "已有任务在运行，非标扫描未启动"
	nsbRequestInvalidMessage = "非标启动请求无效，请查看服务端日志"
	nsbValidateMessage       = "非标参数校验失败，请查看服务端日志"
	nsbLoadFailedMessage     = "非标输入加载失败，请查看服务端日志"
	nsbResolveFailedMessage  = "非标目标解析失败，请查看服务端日志"
	nsbNoInputMessage        = "没有可用的非标输入目标，请检查文件、URL 或混合输入"
	nsbScanFailedMessage     = "非标扫描失败，请查看服务端日志"
	nsbScanPreparingMessage  = "正在加载非标输入与位置数据"
	nsbScanCompletedTemplate = "扫描完成，命中 %d 个"
)

// nsbStartFailedPayload 是 nsb/start_failed 的 data 负载。
//
// Message 必须是固定安全的面向用户中文文案，不得包含路径、URL userinfo、
// 令牌或原始错误；细节仅写入服务端脱敏日志。
type nsbStartFailedPayload struct {
	// Message 是前端可直接展示的固定失败提示。
	Message string `json:"message"`
}

// nsbRequestPayload 是 nsb/start 的原始负载。
//
// Config 保留原始字节，便于用带指针字段的局部结构只覆盖 nsb 分节，未知字段忽略。
type nsbRequestPayload struct {
	// Config 是局部配置覆盖原文；缺失或 null 时使用 Store 当前配置。
	Config json.RawMessage `json:"config"`
}

// nsbConfigPatch 是 config 覆盖的局部结构，仅覆盖非标扫描相关字段。
//
// 所有字段使用指针以区分“未提供”与零值，避免前端只提交部分字段时意外清空
// 已保存配置；不包含 output/network/密钥等字段。合并结果不写回 config.Store。
type nsbConfigPatch struct {
	// NSB 覆盖 nsb 分节。
	NSB *nsbPatch `json:"nsb"`
}

// nsbPatch 是 nsb 分节的局部覆盖。
type nsbPatch struct {
	// File 覆盖服务端输入文件路径。
	File *string `json:"file"`
	// SourceURL 覆盖网络输入 URL。
	SourceURL *string `json:"sourceURL"`
	// Mixed 覆盖逐行混合输入文本。
	Mixed *string `json:"mixed"`
	// FallbackPort 覆盖输入缺省端口。
	FallbackPort *int `json:"fallbackPort"`
	// Threads 覆盖扫描并发。
	Threads *int `json:"threads"`
	// Delay 覆盖延迟阈值（毫秒）。
	Delay *int `json:"delay"`
	// DC 覆盖结果数据中心过滤。
	DC *string `json:"dc"`
	// TLS 覆盖是否启用 TLS。
	TLS *bool `json:"tls"`
	// Compact 覆盖本地 CSV 精简字段。
	Compact *bool `json:"compact"`
	// Relink 覆盖是否启用链路复验。
	Relink *bool `json:"relink"`
	// RelinkHost 覆盖链路复验探针域名。
	RelinkHost *string `json:"relinkHost"`
	// ResultLimit 覆盖结果上限。
	ResultLimit *int `json:"resultLimit"`
	// Speed 覆盖非标测速子分节。
	Speed *speedPatch `json:"speed"`
}

// nsbResultPayload 是 nsb/result 的 data 负载。
type nsbResultPayload struct {
	// Result 是单条非标扫描结果（完整消息，非精简版）。
	Result model.NSBScanMessage `json:"result"`
}

// nsbScanStats 汇总一次非标扫描的计数，所有读写经互斥锁保护。
//
// OnProgress 与 OnResult/OnFailure 可能并发，计数必须独立加锁；调用方在锁外再做
// Session.Update/广播，避免长时间持锁。
type nsbScanStats struct {
	// mu 保护全部计数字段。
	mu sync.Mutex
	// current 是已完成数量。
	current int
	// total 是总量。
	total int
	// success 是成功命中数量。
	success int
	// failed 是失败数量。
	failed int
	// results 是命中结果数量。
	results int
}

// nsbCounts 是一次计数快照，供锁外构造快照/日志使用。
type nsbCounts struct {
	// current 是已完成数量。
	current int
	// total 是总量。
	total int
	// success 是成功命中数量。
	success int
	// failed 是失败数量。
	failed int
	// results 是命中结果数量。
	results int
}

// setProgress 记录进度完成数与总量。
func (s *nsbScanStats) setProgress(done, total int) {
	s.mu.Lock()
	s.current, s.total = done, total
	s.mu.Unlock()
}

// addResult 记录一次成功命中。
func (s *nsbScanStats) addResult() {
	s.mu.Lock()
	s.success++
	s.results++
	s.mu.Unlock()
}

// addFailure 记录一次失败。
func (s *nsbScanStats) addFailure() {
	s.mu.Lock()
	s.failed++
	s.mu.Unlock()
}

// counts 返回当前计数快照。
func (s *nsbScanStats) counts() nsbCounts {
	s.mu.Lock()
	defer s.mu.Unlock()
	return nsbCounts{
		current: s.current,
		total:   s.total,
		success: s.success,
		failed:  s.failed,
		results: s.results,
	}
}

// nsbHandlers 是 nsb/ 处理器的实例级状态与可注入依赖。
//
// 所有字段均属于单个注册实例，无包级可变状态；loadEndpoints/runNSB/
// resolveEndpoints/loadLocations/dialerFor/openASN 为测试 seam，默认指向真实实现。
// 测试可替换为 fake，从而在不触网、不 sleep 的前提下确定性地触发回调与返回。
type nsbHandlers struct {
	// ctrl 是全局任务控制器。
	ctrl *TaskController
	// store 是实例级配置存储，读取当前配置基线。
	store *config.Store
	// mgr 是管理面运行期代理持有器；位置数据下载按当前值构造 client，可为 nil。
	// 注意：NSB 的 URL 输入源（defaultNSBFetch）属于业务输入，不注入本代理。
	mgr *proxycfg.Manager
	// logs 是系统日志总线，业务失败/忙碌提示经此下发。
	logs *LogHub
	// logf 是服务端内部日志回调，已脱敏；默认 no-op。
	logf func(string, ...any)
	// state 是实例内最近一次成功非标扫描结果，供 reallink/start 复用目标并在
	// 复验成功后替换为保留项；与 officialState 语义一致。
	state *nsbState
	// loadEndpoints 加载并合并 NSB 输入；默认 loadNSBEndpoints。
	loadEndpoints func(context.Context, config.File, func(context.Context, string) ([]byte, error), func(string) ([]byte, error)) ([]scan.Endpoint, error)
	// runNSB 执行非标扫描；默认 scan.RunNSB。
	runNSB func(context.Context, scan.NSBOptions) ([]model.IPTestResult, error)
	// resolveEndpoints 展开域名端点；默认 scan.ResolveEndpoints。
	resolveEndpoints func(context.Context, *netx.Dialer, []scan.Endpoint, int) ([]scan.Endpoint, error)
	// loadLocations 解析位置数据；默认按运行期代理构造管理面 client。
	loadLocations func(context.Context, func(string, ...any)) scan.LocationLookup
	// dialerFor 构造拨号器；默认 dialerFor。
	dialerFor func(config.File) *netx.Dialer
	// openASN 打开 ASN 数据库；默认 geo.OpenASN。
	openASN func(string) (*geo.ASNReader, error)
	// ensureASN 确保 ASN 缓存文件存在（缺失时下载并原子写回）；默认 geo.EnsureASNFile。
	ensureASN func(context.Context, string, func(context.Context, string) ([]byte, error)) error
	// fetchASN 下载 ASN 数据库内容；默认按管理面运行期代理与配置 DNS 构造 client。
	// cfg 透传自任务配置，便于测试 seam 复用；默认实现按 store 当前配置解析 DNS。
	fetchASN func(context.Context, config.File, string) ([]byte, error)
	// inputTimeout 是 runStart 加载/解析阶段的整体超时；默认 nsbInputTimeout。
	//
	// 独立字段仅用于测试缩短等待，避免修改包级常量或引入全局可变状态；生产
	// 构造固定为 nsbInputTimeout（30s），与 defaultNSBFetch 的 HTTP 超时一致。
	inputTimeout time.Duration
	// starting 标记是否有一次异步加载/解析正在进行，防止并发重复发起。
	//
	// 用 atomic.Bool 在处理器读循环内做 CompareAndSwap，保证同一时刻只有一次
	// 加载；加载成功启动任务或失败返回后由 runStart 的 defer 复位。
	starting atomic.Bool
}

// newNSBHandlers 构造非标处理器实例并填充真实实现。
//
// mgr 为管理面运行期代理持有器，可为 nil；默认位置数据下载按当前值重建 HTTP
// 客户端。NSB URL 输入源保持不注入（属业务输入）。
func newNSBHandlers(ctrl *TaskController, store *config.Store, mgr *proxycfg.Manager, logs *LogHub, logf func(string, ...any)) *nsbHandlers {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	h := &nsbHandlers{
		ctrl:  ctrl,
		store: store,
		mgr:   mgr,
		logs:  logs,
		logf:  logf,
		state: &nsbState{},
		loadEndpoints: func(ctx context.Context, cfg config.File, fetch func(context.Context, string) ([]byte, error), readFile func(string) ([]byte, error)) ([]scan.Endpoint, error) {
			return loadNSBEndpointsWithLog(ctx, cfg, fetch, readFile, logf)
		},
		runNSB:           scan.RunNSB,
		resolveEndpoints: scan.ResolveEndpoints,
		dialerFor:        dialerFor,
		openASN:          geo.OpenASN,
		inputTimeout:     nsbInputTimeout,
	}
	// 闭包通过 h.mgr/h.logf 读取注入依赖，确保字段真正生效。
	h.loadLocations = func(ctx context.Context, logf func(string, ...any)) scan.LocationLookup {
		return loadLocationsWithManager(ctx, h.mgr, logf, resolverFromStore(h.store))
	}
	h.ensureASN = geo.EnsureASNFile
	h.fetchASN = func(ctx context.Context, _ config.File, url string) ([]byte, error) {
		client := managementHTTPClient(h.mgr, asnDownloadTimeout, h.logf, resolverFromStore(h.store))
		defer client.CloseIdleConnections()
		return fetchASNData(ctx, client, url)
	}
	return h
}

// RegisterNSBHandlers 注册 nsb/ 命名空间的非标扫描处理器。
//
// 参数：
//   - reg：目标注册表，必须非 nil；
//   - ctrl：全局任务控制器，必须非 nil；
//   - store：实例级配置存储，必须非 nil，用于读取配置基线；
//   - mgr：管理面运行期代理持有器，可为 nil（回退直连）；仅用于位置数据下载，
//     NSB URL 输入源不注入；
//   - logs：系统日志总线，可为 nil（nil 时安全 no-op）；
//   - logf：可选服务端日志回调；nil 时静默。
//
// 返回值：
//   - 成功时返回本次处理器实例持有的 `*nsbState`，供 reallink/start 共享最近非标
//     结果（调用方应把同一实例传给 RegisterReallinkHandlers）；
//   - 失败时返回 nil 与错误。
//
// 注册 nsb/start 一个上行请求处理器；nsb/progress、nsb/result、nsb/complete 由任务
// 控制器或处理器作为空 id 广播下发。任一类型重复注册或参数非法时返回错误，已注册
// 处理器不回滚。
func RegisterNSBHandlers(reg *Registry, ctrl *TaskController, store *config.Store, mgr *proxycfg.Manager, logs *LogHub, logf func(string, ...any)) (*nsbState, error) {
	if reg == nil {
		return nil, errors.New("非标处理器注册表不能为 nil")
	}
	if ctrl == nil {
		return nil, errors.New("任务控制器不能为 nil")
	}
	if store == nil {
		return nil, errors.New("配置存储不能为 nil")
	}
	h := newNSBHandlers(ctrl, store, mgr, logs, logf)
	if err := h.register(reg); err != nil {
		return nil, err
	}
	return h.state, nil
}

// register 把 nsb/start 注册到注册表。
//
// 处理器把连接级上下文透传给 handleStart，确保连接关闭或服务停机时能取消
// 加载/解析阶段；已经启动的扫描任务不随连接取消（与 official/speed 一致）。
func (h *nsbHandlers) register(reg *Registry) error {
	handler := func(ctx context.Context, c *Client, env Envelope) error {
		if c != nil {
			ctx = c.Context()
		}
		return h.handleStart(ctx, env)
	}
	if err := reg.Register(TypeNSBStart, handler); err != nil {
		return fmt.Errorf("注册 %s 处理器失败: %w", TypeNSBStart, err)
	}
	return nil
}

// handleStart 处理 nsb/start：合并局部配置、做廉价 busy 判定后异步加载并启动任务。
//
// 本函数运行在 WS 读循环内，必须尽快返回：只做 decode/merge/validate 与
// ctrl.AnyRunning() 判定，不做下载/DNS。真正加载、域名解析交给 runStart
// goroutine，用连接级 ctx（派生 nsbInputTimeout）控制，连接关闭或停机时可取消；
// 任务真正启动后使用脱离连接的父 ctx，断线不取消扫描，重连靠 task/query 恢复。
//
// 解析、校验、输入加载或域名解析失败只写日志并广播 nsb/start_failed 安全提示，
// 不启动任务，也不返回 system/error；空输入写 warn 并广播同一固定提示。busy 或
// starting 冲突时写固定 warn 日志并广播固定 busy 提示，不影响当前任务。
// starting 用原子标记防止同一时刻有多次加载；ctrl.Start 返回 false（例如并发
// 任务抢先启动）时同样按 busy 处理。连接已关闭时静默返回，不向其它连接广播。
func (h *nsbHandlers) handleStart(ctx context.Context, env Envelope) error {
	if ctx == nil {
		ctx = context.Background()
	}
	// 连接已关闭或服务停机：任何失败路径都静默返回，不向其它连接广播。
	if ctx.Err() != nil {
		return nil
	}
	payload, err := decodeNSBPayload(env.Data)
	if err != nil {
		logHandlerError(h.logf, TypeNSBStart, env.ID, err)
		h.notifyStartFailed(LogLevelError, nsbRequestInvalidMessage)
		return nil
	}
	cfg, err := mergeNSBConfig(h.store.Get(), payload.Config)
	if err != nil {
		logHandlerError(h.logf, TypeNSBStart, env.ID, err)
		h.notifyStartFailed(LogLevelError, nsbRequestInvalidMessage)
		return nil
	}
	if err := config.Validate(cfg); err != nil {
		h.reportValidationError(err)
		return nil
	}
	// 廉价 busy 判定必须在任何下载/DNS 之前，避免读循环被长时间占用。
	if h.ctrl.AnyRunning() {
		h.notifyStartFailed(LogLevelWarn, nsbBusyMessage)
		return nil
	}
	if !h.starting.CompareAndSwap(false, true) {
		h.notifyStartFailed(LogLevelWarn, nsbBusyMessage)
		return nil
	}
	go h.runStart(ctx, cfg)
	return nil
}

// runStart 在独立 goroutine 中加载输入、解析域名并启动非标任务。
//
// 加载/解析阶段使用连接级 ctx 派生的 loadCtx（叠加 nsbInputTimeout），因此连接
// 关闭或停机时可取消下载/DNS；但任务一旦启动，父上下文改用 context.Background()，
// 与 official/speed 一致：浏览器关闭、刷新或断线不会取消扫描，重连后由 task/query
// 恢复快照。连接在启动前已取消时静默返回，不写业务日志避免停机刷屏；加载失败、
// 空输入、解析失败只写日志/广播 nsb/start_failed 固定提示，不启动任务；ctrl.Start
// 返回 false 时按 busy 广播固定提示。加载超时（loadCtx 已到期）同样按加载失败
// 处理，禁止超时后仍启动任务。无论何种路径都在 defer 中复位 starting。
// 恢复加载/解析阶段的 panic（如注入 seam 的异常），脱敏记日志并广播固定提示、
// 放弃本次启动，避免 goroutine panic 打挂整个进程；panic 不计入任务失败快照。
func (h *nsbHandlers) runStart(connCtx context.Context, cfg config.File) {
	defer h.starting.Store(false)
	defer func() {
		if rec := recover(); rec != nil {
			h.notifyStartFailed(LogLevelError, nsbLoadFailedMessage)
			h.logf("WS nsb/start 加载/解析 panic: %s", sanitizeLogField(redactNSBUserinfo(fmt.Sprint(rec))))
		}
	}()

	loadCtx, cancel := context.WithTimeout(connCtx, h.inputTimeout)
	defer cancel()

	resolver := resolverForConfig(cfg)
	fetch := func(ctx context.Context, rawURL string) ([]byte, error) {
		return defaultNSBFetch(ctx, rawURL, resolver)
	}
	endpoints, err := h.loadEndpoints(loadCtx, cfg, fetch, defaultNSBReadFile)
	if err != nil {
		if connCtx.Err() != nil {
			return
		}
		h.notifyStartFailed(LogLevelError, nsbLoadFailedMessage)
		h.logf("WS nsb/start 加载输入失败: %s", sanitizeLogField(redactNSBUserinfo(err.Error())))
		return
	}
	if len(endpoints) == 0 {
		if connCtx.Err() != nil {
			return
		}
		h.notifyStartFailed(LogLevelWarn, nsbNoInputMessage)
		return
	}
	// maxIPs=0 表示每个域名不限制解析出的 IP 数量（与 legacy 非标行为一致）。
	dialer := h.dialerFor(cfg)
	resolved, err := h.resolveEndpoints(loadCtx, dialer, endpoints, 0)
	if err != nil {
		if connCtx.Err() != nil {
			return
		}
		h.notifyStartFailed(LogLevelError, nsbResolveFailedMessage)
		h.logf("WS nsb/start 解析域名失败: %s", sanitizeLogField(redactNSBUserinfo(err.Error())))
		return
	}
	if len(resolved) == 0 {
		if connCtx.Err() != nil {
			return
		}
		h.notifyStartFailed(LogLevelWarn, nsbNoInputMessage)
		return
	}
	// 启动前再次确认连接/服务仍有效且加载未超时，避免停机或超时后仍登记任务。
	if connCtx.Err() != nil {
		return
	}
	if loadCtx.Err() != nil {
		h.notifyStartFailed(LogLevelError, nsbLoadFailedMessage)
		h.logf("WS nsb/start 加载超时: %s", sanitizeLogField(loadCtx.Err().Error()))
		return
	}
	body := func(taskCtx context.Context, session *task.Session) {
		h.runNSBTask(taskCtx, session, cfg, resolved)
	}
	// 任务父 ctx 故意脱离连接：扫描一旦开始就应继续，断线/刷新不取消，
	// 重连由 task/query 恢复；加载阶段仍受 loadCtx（连接级）约束。
	if !h.ctrl.Start(context.Background(), nsbStartLabel, "nsb", nsbStartParams(cfg, len(resolved)), body) {
		h.notifyStartFailed(LogLevelWarn, nsbBusyMessage)
	}
}

// notifyStartFailed 写固定 system/log 并广播 nsb/start_failed 安全提示。
//
// 仅用于 nsb/start 启动前失败路径；不触碰任务快照、历史或进度，避免失败污染
// 扫描基准。message 必须为包内固定安全文案；ctrl 为 nil 时只写日志。
func (h *nsbHandlers) notifyStartFailed(level, message string) {
	h.logs.Log(level, "nsb", message)
	if h.ctrl != nil {
		h.ctrl.broadcast(TypeNSBStartFailed, nsbStartFailedPayload{Message: message})
	}
}

// runNSBTask 是 nsb/start 的任务体。
//
// 先写“扫描准备”快照，尝试打开 ASN 数据库（缺失时降级为 nil），随后调用 runNSB。
// 命中结果异步入队广播 nsb/result；进度按 shouldReportProgress 降频写入快照。
// 取消直接返回；错误写固定失败快照；成功写“扫描完成”快照。所有回调计数经
// nsbScanStats 独立加锁，且不在扫描收集器锁内执行广播。
func (h *nsbHandlers) runNSBTask(ctx context.Context, session *task.Session, cfg config.File, endpoints []scan.Endpoint) {
	stats := &nsbScanStats{}
	enqueue, enqueueProgress, stop := startBroadcastQueue(ctx)
	defer stop()
	session.Update(func(s *task.Snapshot) {
		s.Phase = "扫描准备"
		s.Message = nsbScanPreparingMessage
	})
	asn, closeASN := h.openNSBAsn(ctx, cfg)
	defer closeASN()
	opts := scan.NSBOptions{
		Endpoints:   endpoints,
		Threads:     cfg.NSB.Threads,
		TLS:         cfg.NSB.TLS,
		Delay:       time.Duration(cfg.NSB.Delay) * time.Millisecond,
		ScanMode:    cfg.Scan.Mode,
		TargetDC:    cfg.NSB.DC,
		ResultLimit: cfg.NSB.ResultLimit,
		Locations:   h.loadLocations(ctx, h.logf),
		ASN:         asn,
		Dialer:      h.dialerFor(cfg),
		OnProgress: func(done, total int) {
			stats.setProgress(done, total)
			if !shouldReportProgress(done, total) {
				return
			}
			// 捕获当前计数快照后入队，避免异步执行时读到更晚的计数。
			counts := stats.counts()
			enqueueProgress(func() {
				updateNSBProgress(session, counts, done, total)
			})
		},
		OnResult: func(res model.IPTestResult) {
			stats.addResult()
			enqueue(func() {
				h.ctrl.broadcast(TypeNSBResult, nsbResultPayload{Result: res.ToNSBMessage()})
			})
		},
		OnFailure: func(_ scan.Endpoint, _, _ string) {
			stats.addFailure()
		},
	}
	results, err := h.runNSB(ctx, opts)
	// 先 stop 保证已入队结果先于最终快照/complete 广播；取消时消费端立即退出。
	stop()
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		h.failNSB(session, err)
		return
	}
	// 成功扫描后整体替换最近非标结果，供 reallink/start 复用目标；取消/失败不更新。
	h.state.set(results)
	finalizeNSB(session, len(endpoints), results, stats.counts())
	// 落盘并广播通用最近结果 CSV；在任务体返回前完成，保证先于 task/ended。
	artifact := h.ctrl.results.setNSBResults(results, cfg.Scan.Mode, cfg)
	broadcastResultArtifact(h.ctrl, artifact)
}

// openNSBAsn 按“assets 资产优先、运行基准目录文件兜底、缺失自动下载”打开 ASN 数据库。
//
// 候选路径均经 runtimepath.Resolve 收敛到运行基准目录，与 CLI/G1-7 一致。仅当两个
// 候选都打不开且缓存错误为 os.ErrNotExist 时，才经管理面 client（运行期代理与配置
// DNS）下载到运行基准目录缓存路径；缓存已存在但损坏时不重下、不覆盖。下载前经
// logf 记录提示；下载/打开失败统一汇总为一条脱敏日志（下载提示另计）并返回 nil，
// 扫描继续但不回填 ASN。返回的清理函数总是非 nil，调用方应 defer 调用。
func (h *nsbHandlers) openNSBAsn(ctx context.Context, cfg config.File) (scan.ASNLookup, func()) {
	assetPath := runtimepath.Resolve("assets/" + geo.DefaultASNFilename)
	cachePath := runtimepath.Resolve(geo.DefaultASNFilename)
	failures := make([]string, 0, 3)
	var cacheErr error
	for index, path := range []string{assetPath, cachePath} {
		reader, err := h.openASN(path)
		if err == nil {
			return reader, func() { _ = reader.Close() }
		}
		if index == 1 {
			cacheErr = err
		}
		failures = append(failures, fmt.Sprintf("%s: %s", path, sanitizeLogField(err.Error())))
	}
	if errors.Is(cacheErr, os.ErrNotExist) {
		h.logf("WS 非标扫描：本地 %s 不存在，正在下载到 %s...", geo.DefaultASNFilename, cachePath)
		ensure := h.ensureASN
		if ensure == nil {
			ensure = geo.EnsureASNFile
		}
		fetch := func(ctx context.Context, url string) ([]byte, error) {
			return h.fetchASN(ctx, cfg, url)
		}
		if err := ensure(ctx, geo.DefaultASNFilename, fetch); err != nil {
			failures = append(failures, fmt.Sprintf("自动下载失败: %s", sanitizeLogField(redactNSBUserinfo(err.Error()))))
		} else if reader, err := h.openASN(cachePath); err == nil {
			return reader, func() { _ = reader.Close() }
		} else {
			failures = append(failures, fmt.Sprintf("%s: %s", cachePath, sanitizeLogField(err.Error())))
		}
	}
	if len(failures) > 0 {
		// 各失败项已逐项 sanitize；此处仅拼接并整体脱敏，不再对拼接结果截断，
		// 避免候选路径占满上限把“自动下载失败”等关键原因截掉。
		candidates := strings.Join([]string{sanitizeLogField(assetPath), sanitizeLogField(cachePath)}, ", ")
		h.logf("WS 非标扫描打开 ASN 数据库失败（候选 %s）: %s", candidates, redactNSBUserinfo(strings.Join(failures, "; ")))
	}
	return nil, func() {}
}

// updateNSBProgress 写扫描进度快照（Phase/消息/进度与累计计数）。
//
// counts 由 OnProgress 在入队前捕获，保证异步执行时使用当时的计数快照；本函数只在
// shouldReportProgress 放行时经异步队列调用，不持有扫描进度锁。
func updateNSBProgress(session *task.Session, counts nsbCounts, done, total int) {
	session.Update(func(s *task.Snapshot) {
		s.Phase = "扫描中"
		s.Message = fmt.Sprintf("已扫描 %d/%d", done, total)
		s.Current = done
		s.Total = total
		s.Percent = percentOf(done, total)
		s.ScanTotal = total
		s.ScanSuccess = counts.success
		s.ScanFailed = counts.failed
		s.ResultCount = counts.results
	})
}

// finalizeNSB 写非标扫描完成快照。
//
// total 取输入端点数（含未完成项），计数取 OnResult/OnFailure 的累计值，保证
// 进度与结束快照语义一致。
func finalizeNSB(session *task.Session, total int, results []model.IPTestResult, counts nsbCounts) {
	session.Update(func(s *task.Snapshot) {
		s.Phase = "扫描完成"
		s.Message = fmt.Sprintf(nsbScanCompletedTemplate, len(results))
		s.Current = total
		s.Total = total
		s.Percent = percentOf(total, total)
		s.ResultCount = counts.results
		s.ScanTotal = total
		s.ScanSuccess = counts.success
		s.ScanFailed = counts.failed
	})
}

// failNSB 记录扫描失败并写固定失败快照（详情仅写服务端日志）。
func (h *nsbHandlers) failNSB(session *task.Session, err error) {
	h.logs.Log(LogLevelError, "nsb", nsbScanFailedMessage)
	h.logf("WS nsb/start 扫描失败: %s", sanitizeLogField(err.Error()))
	session.Update(func(s *task.Snapshot) {
		s.Phase = "扫描失败"
		s.Message = nsbScanFailedMessage
	})
}

// decodeNSBPayload 解析 nsb/start 的请求负载。
//
// 缺失或 JSON null 视为空负载；非法 JSON 或结构不匹配返回错误，调用方只记日志
// 且不启动任务。
func decodeNSBPayload(raw json.RawMessage) (nsbRequestPayload, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nsbRequestPayload{}, nil
	}
	var payload nsbRequestPayload
	if err := json.Unmarshal(trimmed, &payload); err != nil {
		return nsbRequestPayload{}, fmt.Errorf("解析非标请求负载失败: %w", err)
	}
	return payload, nil
}

// mergeNSBConfig 把局部 config 覆盖应用到 base 的副本，不写回 Store。
//
// raw 缺失或 null 直接返回 base；结构非法返回错误（仅用于日志）。未知字段由
// encoding/json 默认忽略，非 nsb 分节不会被修改。
func mergeNSBConfig(base config.File, raw json.RawMessage) (config.File, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return base, nil
	}
	var patch nsbConfigPatch
	if err := json.Unmarshal(trimmed, &patch); err != nil {
		return base, fmt.Errorf("解析非标 config 覆盖失败: %w", err)
	}
	if patch.NSB != nil {
		applyNSBPatch(&base.NSB, *patch.NSB)
	}
	return base, nil
}

// applyNSBPatch 把非标分节的指针字段覆盖到目标分节。
func applyNSBPatch(target *config.NSB, patch nsbPatch) {
	if patch.File != nil {
		target.File = *patch.File
	}
	if patch.SourceURL != nil {
		target.SourceURL = *patch.SourceURL
	}
	if patch.Mixed != nil {
		target.Mixed = *patch.Mixed
	}
	if patch.FallbackPort != nil {
		target.FallbackPort = *patch.FallbackPort
	}
	if patch.Threads != nil {
		target.Threads = *patch.Threads
	}
	if patch.Delay != nil {
		target.Delay = *patch.Delay
	}
	if patch.DC != nil {
		target.DC = *patch.DC
	}
	if patch.TLS != nil {
		target.TLS = *patch.TLS
	}
	if patch.Compact != nil {
		target.Compact = *patch.Compact
	}
	if patch.Relink != nil {
		target.Relink = *patch.Relink
	}
	if patch.RelinkHost != nil {
		target.RelinkHost = *patch.RelinkHost
	}
	if patch.ResultLimit != nil {
		target.ResultLimit = *patch.ResultLimit
	}
	if patch.Speed != nil {
		applySpeedPatch(&target.Speed, *patch.Speed)
	}
}

// nsbStartParams 构造非标扫描任务的快照参数（不含密钥等敏感字段）。
func nsbStartParams(cfg config.File, endpointCount int) map[string]any {
	return map[string]any{
		"threads":     cfg.NSB.Threads,
		"tls":         cfg.NSB.TLS,
		"delay":       cfg.NSB.Delay,
		"dc":          cfg.NSB.DC,
		"resultLimit": cfg.NSB.ResultLimit,
		"scanMode":    cfg.Scan.Mode,
		"endpoints":   endpointCount,
	}
}

// reportValidationError 写配置校验失败日志并广播固定 nsb/start_failed 提示。
func (h *nsbHandlers) reportValidationError(err error) {
	h.notifyStartFailed(LogLevelError, nsbValidateMessage)
	h.logf("WS nsb 参数校验失败: %s", sanitizeLogField(err.Error()))
}
