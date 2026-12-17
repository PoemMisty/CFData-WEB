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
	"github.com/PoemMisty/CFData-WEB/internal/model"
	"github.com/PoemMisty/CFData-WEB/internal/netx"
	"github.com/PoemMisty/CFData-WEB/internal/proxycfg"
	"github.com/PoemMisty/CFData-WEB/internal/scan"
	"github.com/PoemMisty/CFData-WEB/internal/task"
)

// official/ 命名空间的消息类型常量，取值与前端 `web/src/lib/ws/protocol.ts` 一致。
const (
	// TypeOfficialStart 是启动官方优选扫描的上行请求。
	TypeOfficialStart = "official/start"
	// TypeOfficialTest 是启动官方详细测试的上行请求。
	TypeOfficialTest = "official/test"
	// TypeOfficialProgress 是官方任务进度下行事件，负载为 {snapshot}。
	TypeOfficialProgress = "official/progress"
	// TypeOfficialResult 是官方扫描命中结果下行事件，负载为 {result}。
	TypeOfficialResult = "official/result"
	// TypeOfficialTestResult 是官方详细测试结果下行事件，负载为 {result}。
	TypeOfficialTestResult = "official/test_result"
	// TypeOfficialComplete 是官方任务结束下行事件，负载同 TaskEndedPayload。
	TypeOfficialComplete = "official/complete"
)

// 官方处理器使用的固定面向用户文案。
//
// 业务失败只写 system/log 与任务快照，不返回 system/error；固定文案不含路径、
// 令牌或原始网络错误，细节仅经 logf 脱敏后写服务端日志。
const (
	officialStartLabel        = "官方优选扫描"
	officialTestLabel         = "官方详细测试"
	officialBusyMessage       = "已有任务在运行，官方扫描未启动"
	officialTestBusyMessage   = "已有任务在运行，官方详细测试未启动"
	officialValidateMessage   = "官方参数校验失败，请查看服务端日志"
	officialScanFailedMessage = "官方扫描失败，请查看服务端日志"
	officialTestFailedMessage = "官方详细测试失败，请查看服务端日志"
	officialNoScanMessage     = "没有可用的官方扫描结果，请先执行扫描"
	officialNoCandidateMsg    = "没有可测试的官方 IP，请先执行扫描或勾选结果"
	officialMissingMetaMsg    = "缺少扫描元数据，数据中心过滤可能过滤全部候选"
)

// officialRequestPayload 是 official/start 与 official/test 的原始负载。
//
// IPs/Candidates 仅 official/test 使用，IPs 指针用于区分“未提供”（nil）与“显式
// 空数组”；Candidates 携带前端当前结果表的扫描行元数据，供实例状态为空时回填。
// Config 保留原始字节，便于用带指针字段的局部结构做部分覆盖，未知字段忽略。
type officialRequestPayload struct {
	// IPs 是显式测试的 IP 列表；nil 表示未提供。
	IPs *[]string `json:"ips"`
	// Candidates 是前端当前扫描行元数据（可选），按 IP 参与候选回填。
	Candidates []scanResultDTO `json:"candidates,omitempty"`
	// Config 是局部配置覆盖原文。
	Config json.RawMessage `json:"config"`
}

// officialConfigPatch 是 config 覆盖的局部结构，仅覆盖官方扫描相关字段。
//
// 所有字段使用指针以区分“未提供”与零值；不包含 output/network/密钥等字段，
// 避免前端请求意外修改敏感或无关配置。合并结果不写回 config.Store。
type officialConfigPatch struct {
	// Scan 覆盖 scan.mode。
	Scan *scanPatch `json:"scan"`
	// Official 覆盖 official 分节。
	Official *officialPatch `json:"official"`
}

// scanPatch 是 scan 分节的局部覆盖。
type scanPatch struct {
	// Mode 覆盖扫描方式（tcping/httping）。
	Mode *string `json:"mode"`
}

// officialPatch 是 official 分节的局部覆盖。
type officialPatch struct {
	// IPType 覆盖 IP 类型（4/6）。
	IPType *int `json:"ipType"`
	// Threads 覆盖扫描并发。
	Threads *int `json:"threads"`
	// Port 覆盖测试端口。
	Port *int `json:"port"`
	// Delay 覆盖延迟阈值（毫秒）。
	Delay *int `json:"delay"`
	// DC 覆盖数据中心过滤。
	DC *string `json:"dc"`
	// Speed 覆盖官方测速子分节。
	Speed *speedPatch `json:"speed"`
}

// speedPatch 是官方测速分节的局部覆盖。
type speedPatch struct {
	// URL 覆盖测速地址。
	URL *string `json:"url"`
	// Threads 覆盖测速并发。
	Threads *int `json:"threads"`
	// MinMB 覆盖测速合格下限。
	MinMB *float64 `json:"minMB"`
	// Limit 覆盖测速结果上限。
	Limit *int `json:"limit"`
}

// scanResultDTO 是 official/result 的展示字段，禁止直接序列化 model.ScanResult。
type scanResultDTO struct {
	// IP 是命中的 IP 地址。
	IP string `json:"ip"`
	// Port 是被探测的端口。
	Port int `json:"port"`
	// DC 是数据中心三字码。
	DC string `json:"dc"`
	// DCCountry 是数据中心所属国家/地区。
	DCCountry string `json:"dcCountry"`
	// Region 是数据中心英文地区名。
	Region string `json:"region"`
	// City 是数据中心英文城市名。
	City string `json:"city"`
	// LatencyStr 是格式化后的延迟文本（含单位）。
	LatencyStr string `json:"latencyStr"`
}

// scanResultPayload 是 official/result 的 data 负载。
type scanResultPayload struct {
	// Result 是单条扫描结果。
	Result scanResultDTO `json:"result"`
}

// testResultDTO 是 official/test_result 的展示字段，禁止直接序列化 model.TestResult。
type testResultDTO struct {
	// IP 是被测试的 IP 地址。
	IP string `json:"ip"`
	// Port 是被测试的端口。
	Port int `json:"port"`
	// DC 是数据中心三字码。
	DC string `json:"dc"`
	// DCCountry 是数据中心所属国家/地区。
	DCCountry string `json:"dcCountry"`
	// Region 是数据中心英文地区名。
	Region string `json:"region"`
	// City 是数据中心英文城市名。
	City string `json:"city"`
	// MinLatency 是最小延迟的 `<毫秒>ms` 文本。
	MinLatency string `json:"minLatency"`
	// MaxLatency 是最大延迟的 `<毫秒>ms` 文本。
	MaxLatency string `json:"maxLatency"`
	// AvgLatency 是平均延迟的 `<毫秒>ms` 文本（截断毫秒）。
	AvgLatency string `json:"avgLatency"`
	// LossRate 是原样丢包率（0..1）。
	LossRate float64 `json:"lossRate"`
	// Speed 是原样测速文本。
	Speed string `json:"speed"`
}

// testResultPayload 是 official/test_result 的 data 负载。
type testResultPayload struct {
	// Result 是单条详细测试结果。
	Result testResultDTO `json:"result"`
}

// officialState 保存实例内最近一次成功官方扫描的命中结果。
//
// 使用独立互斥锁保护切片；新扫描成功后整体替换，重启后自然清空。official/test
// 未显式提供 ips 时读取该状态。返回值总是副本，调用方修改不会影响内部状态。
type officialState struct {
	// mu 保护 lastScan。
	mu sync.Mutex
	// lastScan 是最近一次成功扫描的命中结果。
	lastScan []model.ScanResult
}

// set 用 results 整体替换最近扫描结果（复制底层数组）。
func (s *officialState) set(results []model.ScanResult) {
	s.mu.Lock()
	s.lastScan = append([]model.ScanResult(nil), results...)
	s.mu.Unlock()
}

// last 返回最近扫描结果的副本；无结果时返回 nil/空切片。
func (s *officialState) last() []model.ScanResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]model.ScanResult(nil), s.lastScan...)
}

// officialScanStats 汇总一次官方扫描/测试的计数，所有读写经互斥锁保护。
//
// 回调可能并发（OnProgress 与 OnResult/OnFailure 来自不同执行路径），因此计数
// 必须独立加锁；调用方在锁外再做 Session.Update/broadcast，避免长时间持锁。
type officialScanStats struct {
	// mu 保护全部计数字段。
	mu sync.Mutex
	// current 是已完成数量。
	current int
	// total 是总量。
	total int
	// success 是成功数量。
	success int
	// failed 是失败数量。
	failed int
	// results 是命中结果数量。
	results int
}

// officialCounts 是一次计数快照，供锁外构造快照/日志使用。
type officialCounts struct {
	// current 是已完成数量。
	current int
	// total 是总量。
	total int
	// success 是成功数量。
	success int
	// failed 是失败数量。
	failed int
	// results 是命中结果数量。
	results int
}

// setProgress 记录进度完成数与总量。
func (s *officialScanStats) setProgress(done, total int) {
	s.mu.Lock()
	s.current, s.total = done, total
	s.mu.Unlock()
}

// addResult 记录一次成功命中。
func (s *officialScanStats) addResult() {
	s.mu.Lock()
	s.success++
	s.results++
	s.mu.Unlock()
}

// addFailure 记录一次失败。
func (s *officialScanStats) addFailure() {
	s.mu.Lock()
	s.failed++
	s.mu.Unlock()
}

// counts 返回当前计数快照。
func (s *officialScanStats) counts() officialCounts {
	s.mu.Lock()
	defer s.mu.Unlock()
	return officialCounts{
		current: s.current,
		total:   s.total,
		success: s.success,
		failed:  s.failed,
		results: s.results,
	}
}

// officialHandlers 是 official/ 处理器的实例级状态与可注入依赖。
//
// 所有字段均属于单个注册实例，无包级可变状态；runOfficial/runDetailed/sourceFor/
// loadLocations/dialerFor 为测试 seam，默认指向真实实现。测试可替换为 fake，
// 从而在不触网、不 sleep 的前提下确定性地触发回调与返回。
type officialHandlers struct {
	// ctrl 是全局任务控制器。
	ctrl *TaskController
	// store 是实例级配置存储，读取当前配置基线。
	store *config.Store
	// mgr 是管理面运行期代理持有器；IP 段与位置数据下载按当前值构造 client，
	// 可为 nil（回退直连）。
	mgr *proxycfg.Manager
	// logs 是系统日志总线，业务失败/忙碌提示经此下发。
	logs *LogHub
	// logf 是服务端内部日志回调，已脱敏；默认 no-op。
	logf func(string, ...any)
	// state 是实例内最近一次官方扫描结果。
	state *officialState
	// runOfficial 执行官方扫描；默认 scan.RunOfficial。
	runOfficial func(context.Context, scan.OfficialOptions) ([]model.ScanResult, []model.DataCenterInfo, error)
	// runDetailed 执行详细测试；默认 scan.RunDetailedTest。
	runDetailed func(context.Context, scan.DetailedOptions) ([]model.TestResult, error)
	// sourceFor 返回 IP 段来源；默认按运行期代理构造管理面 client。
	sourceFor func(int) scan.Source
	// loadLocations 解析位置数据；默认按运行期代理构造管理面 client。
	loadLocations func(context.Context, func(string, ...any)) scan.LocationLookup
	// dialerFor 构造拨号器；默认 dialerFor。
	dialerFor func(config.File) *netx.Dialer
}

// newOfficialHandlers 构造官方处理器实例并填充真实实现。
//
// mgr 为管理面运行期代理持有器，可为 nil。默认 seam 会在每次读取 IP 段/下载
// 位置数据时按 mgr 当前值重建 HTTP 客户端，使 proxy/set 即时生效。
func newOfficialHandlers(ctrl *TaskController, store *config.Store, mgr *proxycfg.Manager, logs *LogHub, logf func(string, ...any)) *officialHandlers {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	h := &officialHandlers{
		ctrl:        ctrl,
		store:       store,
		mgr:         mgr,
		logs:        logs,
		logf:        logf,
		state:       &officialState{},
		runOfficial: scan.RunOfficial,
		runDetailed: scan.RunDetailedTest,
		dialerFor:   dialerFor,
	}
	// 闭包通过 h.mgr/h.logf 读取注入依赖，确保字段真正生效（而非捕获构造参数）。
	h.sourceFor = func(ipType int) scan.Source {
		client := managementHTTPClient(h.mgr, officialIPDownloadTimeout, h.logf, resolverFromStore(h.store))
		return sourceWithClient{inner: officialSourceWithClient(ipType, client), client: client}
	}
	h.loadLocations = func(ctx context.Context, logf func(string, ...any)) scan.LocationLookup {
		return loadLocationsWithManager(ctx, h.mgr, logf, resolverFromStore(h.store))
	}
	return h
}

// RegisterOfficialHandlers 注册 official/ 命名空间的官方扫描与详细测试处理器。
//
// 参数：
//   - reg：目标注册表，必须非 nil；
//   - ctrl：全局任务控制器，必须非 nil；
//   - store：实例级配置存储，必须非 nil，用于读取配置基线；
//   - mgr：管理面运行期代理持有器，可为 nil（回退直连）；
//   - logs：系统日志总线，可为 nil（nil 时安全 no-op）；
//   - logf：可选服务端日志回调；nil 时静默。
//
// 注册 official/start、official/test 两个上行请求处理器；official/progress、
// official/result、official/test_result、official/complete 由任务控制器或处理器
// 作为空 id 广播下发。任一类型重复注册或参数非法时返回错误，已注册处理器不回滚。
func RegisterOfficialHandlers(reg *Registry, ctrl *TaskController, store *config.Store, mgr *proxycfg.Manager, logs *LogHub, logf func(string, ...any)) error {
	if reg == nil {
		return errors.New("官方处理器注册表不能为 nil")
	}
	if ctrl == nil {
		return errors.New("任务控制器不能为 nil")
	}
	if store == nil {
		return errors.New("配置存储不能为 nil")
	}
	return newOfficialHandlers(ctrl, store, mgr, logs, logf).register(reg)
}

// register 把 official/start 与 official/test 注册到注册表。
func (h *officialHandlers) register(reg *Registry) error {
	handlers := []struct {
		typ     string
		handler Handler
	}{
		{TypeOfficialStart, func(_ context.Context, _ *Client, env Envelope) error {
			return h.handleStart(env)
		}},
		{TypeOfficialTest, func(_ context.Context, _ *Client, env Envelope) error {
			return h.handleTest(env)
		}},
	}
	for _, item := range handlers {
		if err := reg.Register(item.typ, item.handler); err != nil {
			return fmt.Errorf("注册 %s 处理器失败: %w", item.typ, err)
		}
	}
	return nil
}

// handleStart 处理 official/start：合并局部配置、校验后启动扫描任务。
//
// 解析或校验失败只写日志并返回，不启动任务，也不返回 system/error。任务成功启动
// 后立即返回（fire-and-forget）；busy 时写固定 warn 日志且不影响当前任务。
func (h *officialHandlers) handleStart(env Envelope) error {
	payload, err := decodeOfficialPayload(env.Data)
	if err != nil {
		logHandlerError(h.logf, TypeOfficialStart, env.ID, err)
		return nil
	}
	cfg, err := mergeOfficialConfig(h.store.Get(), payload.Config)
	if err != nil {
		logHandlerError(h.logf, TypeOfficialStart, env.ID, err)
		return nil
	}
	if err := config.Validate(cfg); err != nil {
		h.reportValidationError(err)
		return nil
	}
	body := func(ctx context.Context, session *task.Session) {
		h.runOfficialTask(ctx, session, cfg)
	}
	if !h.ctrl.Start(context.Background(), officialStartLabel, "official", officialStartParams(cfg), body) {
		h.logs.Log(LogLevelWarn, "official", officialBusyMessage)
	}
	return nil
}

// handleTest 处理 official/test：确定候选 IP、合并配置后启动详细测试任务。
func (h *officialHandlers) handleTest(env Envelope) error {
	payload, err := decodeOfficialPayload(env.Data)
	if err != nil {
		logHandlerError(h.logf, TypeOfficialTest, env.ID, err)
		return nil
	}
	cfg, err := mergeOfficialConfig(h.store.Get(), payload.Config)
	if err != nil {
		logHandlerError(h.logf, TypeOfficialTest, env.ID, err)
		return nil
	}
	if err := config.Validate(cfg); err != nil {
		h.reportValidationError(err)
		return nil
	}
	candidates, ok := h.testCandidates(payload.IPs, payload.Candidates, cfg)
	if !ok {
		return nil
	}
	body := func(ctx context.Context, session *task.Session) {
		h.runDetailedTask(ctx, session, cfg, candidates)
	}
	if !h.ctrl.Start(context.Background(), officialTestLabel, "official", officialTestParams(cfg, len(candidates)), body) {
		h.logs.Log(LogLevelWarn, "official", officialTestBusyMessage)
	}
	return nil
}

// runOfficialTask 是 official/start 的任务体。
//
// 先经 session 更新“扫描准备”阶段，加载 IP 段/位置/拨号器后调用 runOfficial。
// 命中结果只做计数并异步入队广播，避免在扫描收集器锁内执行广播；进度按
// shouldReportProgress 降频写入快照。取消直接返回；错误写固定日志与“扫描失败”
// 快照；成功则替换最近扫描结果并写“扫描完成”快照与 DC 摘要。所有回调计数经
// officialScanStats 独立加锁。
func (h *officialHandlers) runOfficialTask(ctx context.Context, session *task.Session, cfg config.File) {
	stats := &officialScanStats{}
	enqueue, enqueueProgress, stop := startBroadcastQueue(ctx)
	defer stop()
	session.Update(func(s *task.Snapshot) {
		s.Phase = "扫描准备"
		s.Message = "正在加载官方 IP 段与位置数据"
	})
	opts := scan.OfficialOptions{
		IPType:    cfg.Official.IPType,
		Threads:   cfg.Official.Threads,
		Port:      cfg.Official.Port,
		Delay:     officialDelay(cfg),
		ScanMode:  cfg.Scan.Mode,
		Source:    h.sourceFor(cfg.Official.IPType),
		Locations: h.loadLocations(ctx, h.logf),
		Dialer:    h.dialerFor(cfg),
		OnProgress: func(done, total int) {
			stats.setProgress(done, total)
			if !shouldReportProgress(done, total) {
				return
			}
			// 捕获当前计数快照后入队，避免异步执行时读到更晚的计数。
			counts := stats.counts()
			enqueueProgress(func() {
				updateOfficialProgress(session, counts, done, total)
			})
		},
		OnResult: func(res model.ScanResult) {
			stats.addResult()
			enqueue(func() {
				h.ctrl.broadcast(TypeOfficialResult, scanResultPayload{Result: toScanResultDTO(res)})
			})
		},
		OnFailure: func(_, _, _ string) {
			stats.addFailure()
		},
	}
	results, _, err := h.runOfficial(ctx, opts)
	// 先 stop 保证已入队结果先于最终快照/complete 广播；取消时消费端立即退出。
	stop()
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		h.failOfficial(session, err)
		return
	}
	h.state.set(results)
	finalizeOfficial(session, results, stats.counts())
	// 落盘并广播通用最近结果 CSV；在任务体返回前完成，保证先于 task/ended。
	artifact := h.ctrl.results.setOfficialScan(results, cfg.Scan.Mode, cfg)
	broadcastResultArtifact(h.ctrl, artifact)
}

// runDetailedTask 是 official/test 的任务体。
//
// 调用 runDetailed 并把命中结果异步入队广播为 official/test_result；进度按
// shouldReportProgress 降频写入快照。取消直接返回，错误写固定日志与失败快照，
// 成功写“详细测试完成”快照。stop 在 run 返回后调用，保证结果先于 complete。
// 零命中结果时跳过 CSV 写盘/广播（保留上一份 CSV），清空官方测试记忆并仅写服务端日志。
func (h *officialHandlers) runDetailedTask(ctx context.Context, session *task.Session, cfg config.File, candidates []model.ScanResult) {
	stats := &officialScanStats{}
	enqueue, enqueueProgress, stop := startBroadcastQueue(ctx)
	defer stop()
	session.Update(func(s *task.Snapshot) {
		s.Phase = "详细测试准备"
		s.Message = "正在准备官方详细测试"
	})
	opts := scan.DetailedOptions{
		Candidates: candidates,
		DC:         cfg.Official.DC,
		Threads:    cfg.Official.Threads,
		Port:       cfg.Official.Port,
		Delay:      officialDelay(cfg),
		ScanMode:   cfg.Scan.Mode,
		Dialer:     h.dialerFor(cfg),
		OnProgress: func(done, total int) {
			stats.setProgress(done, total)
			if !shouldReportProgress(done, total) {
				return
			}
			counts := stats.counts()
			enqueueProgress(func() {
				updateDetailedProgress(session, counts, done, total)
			})
		},
		OnResult: func(res model.TestResult) {
			stats.addResult()
			enqueue(func() {
				h.ctrl.broadcast(TypeOfficialTestResult, testResultPayload{Result: toTestResultDTO(res)})
			})
		},
		OnFailure: func(_, _, _ string) {
			stats.addFailure()
		},
	}
	results, err := h.runDetailed(ctx, opts)
	stop()
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		h.failDetailed(session, err)
		return
	}
	finalizeDetailed(session, results, stats.counts())
	if len(results) == 0 {
		// 零结果时若调用 setOfficialTests(nil) 会写出仅表头的 <file>-test.csv，并让
		// latestArtifact 指向空的测试 artifact，却仍下发“详细测试完成”。这里跳过写盘/
		// 广播，保留上一份 -test.csv；同时清空官方测试记忆，避免后续官方测速合并上一轮
		// 陈旧测试后重写。详细测试只写 -test.csv，不覆盖扫描 -scan.csv。只写服务端日志
		// （固定文案，无用户数据）。
		h.ctrl.results.clearOfficialTests()
		h.logf("WS official/test 无结果，跳过结果 CSV 重写")
		return
	}
	// 详细测试只重写 <file>-test.csv，不覆盖扫描 <file>-scan.csv，并广播通用最近结果
	// CSV；测试扫描方式（cfg.Scan.Mode）独立于扫描方式。
	artifact := h.ctrl.results.setOfficialTests(results, cfg.Scan.Mode, cfg)
	broadcastResultArtifact(h.ctrl, artifact)
}

// updateOfficialProgress 写扫描进度快照（Phase/消息/进度与累计计数）。
//
// counts 由 OnProgress 在入队前捕获，保证异步执行时使用当时的计数快照；本函数
// 只在 shouldReportProgress 放行时经异步队列调用，不持有扫描进度锁。
func updateOfficialProgress(session *task.Session, counts officialCounts, done, total int) {
	percent := percentOf(done, total)
	session.Update(func(s *task.Snapshot) {
		s.Phase = "扫描中"
		s.Message = fmt.Sprintf("已扫描 %d/%d", done, total)
		s.Current = done
		s.Total = total
		s.Percent = percent
		s.ScanTotal = total
		s.ScanSuccess = counts.success
		s.ScanFailed = counts.failed
		s.ResultCount = counts.results
	})
}

// shouldReportProgress 判断是否需要把本次进度写入快照并触发广播。
//
// 降频规则：总量较小时逐条上报，规模较大时按 total/100 的步长上报，并始终在
// 完成时上报；total<=0 视为未知规模，逐条上报。这样可将每个 IP 的快照广播量从
// O(n) 降到约 O(100)，同时不丢失最终进度。
func shouldReportProgress(done, total int) bool {
	if done <= 0 || total <= 0 || done >= total {
		return true
	}
	stride := total / 100
	if stride < 1 {
		stride = 1
	}
	return done%stride == 0
}

// updateDetailedProgress 写详细测试进度快照与累计成功/失败数。
//
// counts 由 OnProgress 入队前捕获；与 finalizeDetailed 保持同一语义：
// ScanTotal=total、ScanSuccess=success、ScanFailed=failed、TestCount=success，
// 进度与结束快照不应互相矛盾。
func updateDetailedProgress(session *task.Session, counts officialCounts, done, total int) {
	percent := percentOf(done, total)
	session.Update(func(s *task.Snapshot) {
		s.Phase = "详细测试中"
		s.Message = fmt.Sprintf("已测试 %d/%d", done, total)
		s.Current = done
		s.Total = total
		s.Percent = percent
		s.ScanTotal = total
		s.ScanSuccess = counts.success
		s.ScanFailed = counts.failed
		s.TestCount = counts.success
	})
}

// finalizeOfficial 写官方扫描完成快照与 DC 摘要。
func finalizeOfficial(session *task.Session, results []model.ScanResult, counts officialCounts) {
	dcCount, dcInfo := summarizeDataCenters(results)
	session.Update(func(s *task.Snapshot) {
		s.Phase = "扫描完成"
		s.Message = fmt.Sprintf("扫描完成，命中 %d 个", len(results))
		s.Current = counts.total
		s.Total = counts.total
		s.Percent = percentOf(counts.total, counts.total)
		s.ResultCount = counts.results
		s.ScanTotal = counts.total
		s.ScanSuccess = counts.success
		s.ScanFailed = counts.failed
		s.DCCount = dcCount
		s.DCInfo = dcInfo
	})
}

// finalizeDetailed 写官方详细测试完成快照。
func finalizeDetailed(session *task.Session, results []model.TestResult, counts officialCounts) {
	session.Update(func(s *task.Snapshot) {
		s.Phase = "详细测试完成"
		s.Message = fmt.Sprintf("详细测试完成，成功 %d 个", len(results))
		s.Current = counts.total
		s.Total = counts.total
		s.Percent = percentOf(counts.total, counts.total)
		s.ScanTotal = counts.total
		s.ScanSuccess = counts.success
		s.ScanFailed = counts.failed
		s.TestCount = counts.success
	})
}

// failOfficial 记录扫描失败并写固定失败快照（详情仅写服务端日志）。
func (h *officialHandlers) failOfficial(session *task.Session, err error) {
	h.logs.Log(LogLevelError, "official", officialScanFailedMessage)
	h.logf("WS official/start 扫描失败: %s", sanitizeLogField(err.Error()))
	session.Update(func(s *task.Snapshot) {
		s.Phase = "扫描失败"
		s.Message = officialScanFailedMessage
	})
}

// failDetailed 记录详细测试失败并写固定失败快照。
func (h *officialHandlers) failDetailed(session *task.Session, err error) {
	h.logs.Log(LogLevelError, "official", officialTestFailedMessage)
	h.logf("WS official/test 详细测试失败: %s", sanitizeLogField(err.Error()))
	session.Update(func(s *task.Snapshot) {
		s.Phase = "详细测试失败"
		s.Message = officialTestFailedMessage
	})
}

// testCandidates 确定详细测试的候选 IP。
//
// 候选元数据按 IP 合并实例内最近扫描结果（last）与请求携带的 candidates，后者覆盖
// 前者（请求元数据对应用户当前看到的结果，优先采信）。ips 为 nil 时保持“使用最近
// 一次成功扫描结果”语义（为空则记日志并返回 false，忽略请求 candidates）。显式 ips
// 时按 IP 从合并结果回填 DC/DCCountry/Region/City/Port，未命中回退 {IP, 配置端口}，
// 去重保序。显式 ips 且合并后仍无任何元数据时，若配置了 DC 过滤，额外提示过滤可能
// 过滤全部候选（仍按现有流程执行）。最终无候选也记日志并返回 false。
func (h *officialHandlers) testCandidates(ips *[]string, requested []scanResultDTO, cfg config.File) ([]model.ScanResult, bool) {
	last := h.state.last()
	var candidates []model.ScanResult
	if ips == nil {
		if len(last) == 0 {
			h.logs.Log(LogLevelWarn, "official", officialNoScanMessage)
			return nil, false
		}
		candidates = last
	} else {
		merged := mergeCandidateMeta(last, requested)
		// 仅在完全无元数据（无实例扫描且请求未携带）时才提示缺元数据，
		// 避免恢复上次结果/后端重启后带 candidates 的请求被误报。
		if len(merged) == 0 && cfg.Official.DC != "" {
			h.logs.Log(LogLevelWarn, "official", officialMissingMetaMsg)
		}
		candidates = matchCandidates(*ips, merged, cfg.Official.Port)
	}
	if len(candidates) == 0 {
		h.logs.Log(LogLevelWarn, "official", officialNoCandidateMsg)
		return nil, false
	}
	return candidates, true
}

// mergeCandidateMeta 按 IP 合并扫描元数据，requested 覆盖 last 的同 IP 项。
//
// 返回顺序为 last 的首次出现顺序，再追加 requested 中的新 IP；同 IP 保留最新值。
// 请求行 IP 去除首尾空白，空 IP 跳过；请求中的未知字段不参与（仅展示字段）。
//
// 候选 Port 目前仅供元数据完整性：详细测试实际使用 cfg.Official.Port
// （scan.RunDetailedTest 从不读取候选 Port），故这里不做 <=0 兜底。
func mergeCandidateMeta(last []model.ScanResult, requested []scanResultDTO) []model.ScanResult {
	byIP := make(map[string]model.ScanResult, len(last)+len(requested))
	order := make([]string, 0, len(last)+len(requested))
	for _, item := range last {
		if _, ok := byIP[item.IP]; !ok {
			order = append(order, item.IP)
		}
		byIP[item.IP] = item
	}
	for _, item := range requested {
		ip := strings.TrimSpace(item.IP)
		if ip == "" {
			continue
		}
		if _, ok := byIP[ip]; !ok {
			order = append(order, ip)
		}
		byIP[ip] = model.ScanResult{
			IP:         ip,
			Port:       item.Port,
			DataCenter: item.DC,
			DCCountry:  item.DCCountry,
			Region:     item.Region,
			City:       item.City,
			LatencyStr: item.LatencyStr,
		}
	}
	out := make([]model.ScanResult, 0, len(order))
	for _, ip := range order {
		out = append(out, byIP[ip])
	}
	return out
}

// matchCandidates 按 IP 去重保序地构造候选，并从 last 回填匹配结果。
func matchCandidates(ips []string, last []model.ScanResult, defaultPort int) []model.ScanResult {
	byIP := make(map[string]model.ScanResult, len(last))
	for _, item := range last {
		byIP[item.IP] = item
	}
	seen := make(map[string]struct{}, len(ips))
	out := make([]model.ScanResult, 0, len(ips))
	for _, raw := range ips {
		ip := strings.TrimSpace(raw)
		if ip == "" {
			continue
		}
		if _, ok := seen[ip]; ok {
			continue
		}
		seen[ip] = struct{}{}
		cand, ok := byIP[ip]
		if !ok {
			cand = model.ScanResult{IP: ip, Port: defaultPort}
		}
		out = append(out, cand)
	}
	return out
}

// summarizeDataCenters 汇总结果中的数据中心数量与展示文本。
//
// 输出格式为 `HKG(Hong Kong), SJC`；城市为空时只写三字码。保持首次出现顺序，
// 与扫描结果按延迟排序的展示顺序一致。
func summarizeDataCenters(results []model.ScanResult) (int, string) {
	cities := make(map[string]string, len(results))
	order := make([]string, 0, len(results))
	for _, res := range results {
		dc := strings.TrimSpace(res.DataCenter)
		if dc == "" {
			continue
		}
		if _, ok := cities[dc]; ok {
			continue
		}
		cities[dc] = strings.TrimSpace(res.City)
		order = append(order, dc)
	}
	parts := make([]string, 0, len(order))
	for _, dc := range order {
		if city := cities[dc]; city != "" {
			parts = append(parts, fmt.Sprintf("%s(%s)", dc, city))
			continue
		}
		parts = append(parts, dc)
	}
	return len(order), strings.Join(parts, ", ")
}

// decodeOfficialPayload 解析 official/start 与 official/test 的请求负载。
//
// 缺失或 JSON null 视为空负载；非法 JSON 或结构不匹配返回错误，调用方只记日志
// 且不启动任务。
func decodeOfficialPayload(raw json.RawMessage) (officialRequestPayload, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return officialRequestPayload{}, nil
	}
	var payload officialRequestPayload
	if err := json.Unmarshal(trimmed, &payload); err != nil {
		return officialRequestPayload{}, fmt.Errorf("解析官方请求负载失败: %w", err)
	}
	return payload, nil
}

// mergeOfficialConfig 把局部 config 覆盖应用到 base 的副本，不写回 Store。
//
// raw 缺失或 null 直接返回 base；结构非法返回错误（仅用于日志）。未知字段由
// encoding/json 默认忽略。
func mergeOfficialConfig(base config.File, raw json.RawMessage) (config.File, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return base, nil
	}
	var patch officialConfigPatch
	if err := json.Unmarshal(trimmed, &patch); err != nil {
		return base, fmt.Errorf("解析 config 覆盖失败: %w", err)
	}
	applyOfficialPatch(&base, patch)
	return base, nil
}

// applyOfficialPatch 把局部覆盖写入配置副本。
func applyOfficialPatch(base *config.File, patch officialConfigPatch) {
	if patch.Scan != nil && patch.Scan.Mode != nil {
		base.Scan.Mode = *patch.Scan.Mode
	}
	if patch.Official == nil {
		return
	}
	applyOfficialSection(&base.Official, *patch.Official)
}

// applyOfficialSection 把 official 分节的指针字段覆盖到目标分节。
func applyOfficialSection(target *config.Official, patch officialPatch) {
	if patch.IPType != nil {
		target.IPType = *patch.IPType
	}
	if patch.Threads != nil {
		target.Threads = *patch.Threads
	}
	if patch.Port != nil {
		target.Port = *patch.Port
	}
	if patch.Delay != nil {
		target.Delay = *patch.Delay
	}
	if patch.DC != nil {
		target.DC = *patch.DC
	}
	if patch.Speed != nil {
		applySpeedPatch(&target.Speed, *patch.Speed)
	}
}

// applySpeedPatch 把测速分节的指针字段覆盖到目标分节。
func applySpeedPatch(target *config.Speed, patch speedPatch) {
	if patch.URL != nil {
		target.URL = *patch.URL
	}
	if patch.Threads != nil {
		target.Threads = *patch.Threads
	}
	if patch.MinMB != nil {
		target.MinMB = *patch.MinMB
	}
	if patch.Limit != nil {
		target.Limit = *patch.Limit
	}
}

// officialStartParams 构造扫描任务的快照参数（不含密钥等敏感字段）。
func officialStartParams(cfg config.File) map[string]any {
	return map[string]any{
		"ipType":   cfg.Official.IPType,
		"threads":  cfg.Official.Threads,
		"port":     cfg.Official.Port,
		"delay":    cfg.Official.Delay,
		"dc":       cfg.Official.DC,
		"scanMode": cfg.Scan.Mode,
	}
}

// officialTestParams 构造详细测试任务的快照参数。
func officialTestParams(cfg config.File, candidateCount int) map[string]any {
	params := officialStartParams(cfg)
	params["candidates"] = candidateCount
	return params
}

// officialDelay 把配置中的毫秒阈值转换为 time.Duration。
func officialDelay(cfg config.File) time.Duration {
	return time.Duration(cfg.Official.Delay) * time.Millisecond
}

// percentOf 计算百分比；total<=0 时返回 0，避免除零。
func percentOf(done, total int) float64 {
	if total <= 0 {
		return 0
	}
	return float64(done) / float64(total) * 100
}

// toScanResultDTO 把 model.ScanResult 映射为协议展示字段。
func toScanResultDTO(res model.ScanResult) scanResultDTO {
	return scanResultDTO{
		IP:         res.IP,
		Port:       res.Port,
		DC:         res.DataCenter,
		DCCountry:  res.DCCountry,
		Region:     res.Region,
		City:       res.City,
		LatencyStr: res.LatencyStr,
	}
}

// toTestResultDTO 把 model.TestResult 映射为协议展示字段。
//
// min/max/avg 使用毫秒截断的 `%dms` 文本（对应 AvgLatency.Milliseconds()），
// lossRate 与 speed 原样保留。
func toTestResultDTO(res model.TestResult) testResultDTO {
	return testResultDTO{
		IP:         res.IP,
		Port:       res.Port,
		DC:         res.DataCenter,
		DCCountry:  res.DCCountry,
		Region:     res.Region,
		City:       res.City,
		MinLatency: fmt.Sprintf("%dms", res.MinLatency.Milliseconds()),
		MaxLatency: fmt.Sprintf("%dms", res.MaxLatency.Milliseconds()),
		AvgLatency: fmt.Sprintf("%dms", res.AvgLatency.Milliseconds()),
		LossRate:   res.LossRate,
		Speed:      res.Speed,
	}
}

// reportValidationError 写配置校验失败日志（system/log error + 脱敏内部日志）。
func (h *officialHandlers) reportValidationError(err error) {
	h.logs.Log(LogLevelError, "official", officialValidateMessage)
	h.logf("WS official 参数校验失败: %s", sanitizeLogField(err.Error()))
}
