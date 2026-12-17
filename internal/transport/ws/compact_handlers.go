package ws

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/model"
	"github.com/PoemMisty/CFData-WEB/internal/netx"
	"github.com/PoemMisty/CFData-WEB/internal/proxycfg"
	"github.com/PoemMisty/CFData-WEB/internal/scan"
	"github.com/PoemMisty/CFData-WEB/internal/task"
)

// compact/ 命名空间的消息类型常量，取值与前端 `web/src/lib/ws/protocol.ts` 一致。
const (
	// TypeCompactStart 是启动 IPv4 地址库精简的上行请求。
	TypeCompactStart = "compact/start"
	// TypeCompactHit 是地址库精简命中下行事件，负载为 {result}（同 official/result）。
	TypeCompactHit = "compact/hit"
)

// 地址库精简的任务参数与固定面向用户文案。
//
// 业务失败/空命中只写 system/log 与任务快照，不返回 system/error；固定文案不含
// 路径、URL 或原始网络错误，细节仅经 logf 脱敏后写服务端日志。
const (
	// compactLabel 是任务展示名称。
	compactLabel = "IPv4 地址库精简"
	// compactThreads 是精简并发拨号数（对齐 legacy）。
	compactThreads = 100
	// compactTimeout 是单次拨号超时（对齐 legacy）。
	compactTimeout = time.Second
	// compactDialPort 是精简拨号端口（对齐 legacy）。
	compactDialPort = 80
	// compactMaxEmptyRounds 是连续无新命中的停止阈值（对齐 legacy）。
	compactMaxEmptyRounds = 2
	// compactLogScope 是 system/log 的归属域。
	compactLogScope = "compact"
	// compactBusyMessage 是已有任务运行时的固定提示。
	compactBusyMessage = "已有任务在运行，地址库精简未启动"
	// compactFailedMessage 是精简执行失败的固定提示。
	compactFailedMessage = "地址库精简失败，请查看服务端日志"
	// compactEmptyMessage 是零命中时保留原库的固定提示。
	compactEmptyMessage = "未发现任何可保留的 IPv4 子网，已保留原始地址库"
	// compactWriteFailedMessage 是写盘失败时保留原库的固定提示。
	compactWriteFailedMessage = "地址库精简结果写入失败，已保留原始地址库"
	// compactCanceledMessage 是任务取消时保留原库的固定提示。
	compactCanceledMessage = "地址库精简已取消，已保留原始地址库"
	// compactCompletedMessage 是精简成功后的固定 info 日志。
	compactCompletedMessage = "地址库精简完成"
)

// compactRequestPayload 是 compact/start 的原始负载。
//
// compact 无额外参数，Config 仅用于占位解析；未知字段由 encoding/json 忽略。
type compactRequestPayload struct {
	// Config 是可选局部配置覆盖原文，当前实现忽略。
	Config json.RawMessage `json:"config"`
}

// compactHandlers 是 compact/ 处理器的实例级状态与可注入依赖。
//
// 所有字段均属于单个注册实例，无包级可变状态；sourceFor/runCompact/writeFile 为
// 测试 seam，默认指向真实实现，测试可替换为假实现以在不联网的前提下确定性触发
// 回调、返回结果与写盘失败。
type compactHandlers struct {
	// ctrl 是全局任务控制器。
	ctrl *TaskController
	// store 是实例级配置存储，用于读取当前配置 DNS 构造出站客户端。
	store *config.Store
	// mgr 是管理面运行期代理持有器；官方 IP 段下载按当前值构造 client，可为 nil。
	mgr *proxycfg.Manager
	// logs 是系统日志总线，业务失败/忙碌提示经此下发。
	logs *LogHub
	// logf 是服务端内部日志回调，已脱敏；默认 no-op。
	logf func(string, ...any)
	// sourceFor 返回精简输入来源；默认按运行期代理构造官方 IPv4 文件/URL 来源。
	sourceFor func(int) scan.Source
	// runCompact 执行地址库精简；默认 scan.RunCompactIPv4。
	runCompact func(context.Context, scan.CompactOptions) (scan.CompactResult, error)
	// dialerFor 构造按配置 DNS 拨号的拨号器；默认 dialerFor。
	dialerFor func(config.File) *netx.Dialer
	// writeFile 原子写回地址库；默认 scan.WriteFileAtomic。
	writeFile func(string, []byte) error
}

// newCompactHandlers 构造地址库精简处理器实例并填充真实实现。
//
// store 用于读取当前配置 DNS 构造出站客户端与拨号器；可为 nil（回退默认配置）。
// mgr 为管理面运行期代理持有器，可为 nil；默认 IP 来源按当前值重建 HTTP 客户端。
func newCompactHandlers(ctrl *TaskController, store *config.Store, mgr *proxycfg.Manager, logs *LogHub, logf func(string, ...any)) *compactHandlers {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	h := &compactHandlers{
		ctrl:       ctrl,
		store:      store,
		mgr:        mgr,
		logs:       logs,
		logf:       logf,
		runCompact: scan.RunCompactIPv4,
		dialerFor:  dialerFor,
		writeFile:  scan.WriteFileAtomic,
	}
	// 闭包通过 h.mgr/h.logf 读取注入依赖，确保字段真正生效。
	h.sourceFor = func(ipType int) scan.Source {
		client := managementHTTPClient(h.mgr, officialIPDownloadTimeout, h.logf, resolverFromStore(h.store))
		return sourceWithClient{inner: officialSourceWithClient(ipType, client), client: client}
	}
	return h
}

// RegisterCompactHandlers 注册 compact/ 命名空间的 IPv4 地址库精简处理器。
//
// 参数：
//   - reg：目标注册表，必须非 nil；
//   - ctrl：全局任务控制器，必须非 nil；
//   - store：实例级配置存储，必须非 nil，用于读取当前配置 DNS；
//   - mgr：管理面运行期代理持有器，可为 nil（回退直连）；
//   - logs：系统日志总线，可为 nil（nil 时安全 no-op）；
//   - logf：可选服务端日志回调；nil 时静默。
//
// 注册 compact/start 一个上行请求处理器；compact/progress、compact/complete 由任务
// 控制器按 mode=compact 广播，compact/hit 由任务体经异步队列广播。任一类型重复
// 注册或参数非法时返回错误，已注册处理器不回滚。
func RegisterCompactHandlers(reg *Registry, ctrl *TaskController, store *config.Store, mgr *proxycfg.Manager, logs *LogHub, logf func(string, ...any)) error {
	if reg == nil {
		return errors.New("地址库精简处理器注册表不能为 nil")
	}
	if ctrl == nil {
		return errors.New("任务控制器不能为 nil")
	}
	if store == nil {
		return errors.New("配置存储不能为 nil")
	}
	return newCompactHandlers(ctrl, store, mgr, logs, logf).register(reg)
}

// register 把 compact/start 注册到注册表。
func (h *compactHandlers) register(reg *Registry) error {
	handler := func(_ context.Context, _ *Client, env Envelope) error {
		return h.handleStart(env)
	}
	if err := reg.Register(TypeCompactStart, handler); err != nil {
		return fmt.Errorf("注册 %s 处理器失败: %w", TypeCompactStart, err)
	}
	return nil
}

// handleStart 处理 compact/start：解析可选负载后启动精简任务。
//
// compact 无额外参数，config 可忽略；负载缺失/null 合法。非法 JSON 只写脱敏日志
// 并返回，不启动任务，也不返回 system/error。busy 时写固定 warn 日志且不影响当前
// 任务。任务启动后立即返回（fire-and-forget）。
func (h *compactHandlers) handleStart(env Envelope) error {
	if _, err := decodeCompactPayload(env.Data); err != nil {
		logHandlerError(h.logf, TypeCompactStart, env.ID, err)
		return nil
	}
	body := func(ctx context.Context, session *task.Session) {
		h.runCompactTask(ctx, session)
	}
	if !h.ctrl.Start(context.Background(), compactLabel, "compact", compactStartParams(), body) {
		h.logs.Log(LogLevelWarn, compactLogScope, compactBusyMessage)
	}
	return nil
}

// runCompactTask 是 compact/start 的任务体。
//
// 先写“精简准备”快照，随后调用可注入的 runCompact（默认 scan.RunCompactIPv4，使用
// 官方 IPv4 源、并发 100、单次超时 1s、端口 80、连续空轮 2）。命中经异步队列广播
// compact/hit（负载同 official/result），进度经异步队列写入快照（控制器据此广播
// compact/progress）。取消写固定 compact 日志（保留原库）且不写文件；执行失败写固定
// 日志与失败快照；零命中写固定 error 日志并保留原库；成功且非空则原子覆盖
// ips-v4.txt，写盘失败保留原库并写固定 error 日志。完成写最终快照（保留子网数）并写
// 固定 info 日志。
func (h *compactHandlers) runCompactTask(ctx context.Context, session *task.Session) {
	enqueue, enqueueProgress, stop := startBroadcastQueue(ctx)
	defer stop()
	session.Update(func(s *task.Snapshot) {
		s.Phase = "精简准备"
		s.Message = "正在加载 IPv4 地址库"
	})
	cfg := config.Default()
	if h.store != nil {
		cfg = h.store.Get()
	}
	opts := scan.CompactOptions{
		Source:         h.sourceFor(4),
		Dialer:         h.dialerFor(cfg),
		Threads:        compactThreads,
		Timeout:        compactTimeout,
		DialPort:       compactDialPort,
		MaxEmptyRounds: compactMaxEmptyRounds,
		OnProgress: func(pass, done, total, found int) {
			enqueueProgress(func() {
				updateCompactProgress(session, pass, done, total, found)
			})
		},
		OnHit: func(_ int, ip string) {
			// OnHit 可能并发触发：只捕获 IP 并异步入队，广播在扫描锁外执行。
			res := model.ScanResult{IP: ip, Port: compactDialPort}
			enqueue(func() {
				h.ctrl.broadcast(TypeCompactHit, scanResultPayload{Result: toScanResultDTO(res)})
			})
		},
	}
	result, err := h.runCompact(ctx, opts)
	stop()
	if ctx.Err() != nil {
		// 取消：不写文件，仅写固定 compact 日志（保留原库）。
		h.logs.Log(LogLevelInfo, compactLogScope, compactCanceledMessage)
		return
	}
	if err != nil {
		h.failCompact(session, err)
		return
	}
	if len(result.Subnets) == 0 {
		h.logs.Log(LogLevelError, compactLogScope, compactEmptyMessage)
		session.Update(func(s *task.Snapshot) {
			s.Phase = "精简完成"
			s.Message = compactEmptyMessage
		})
		return
	}
	if err := h.writeFile(officialIPsV4File, compactFileContent(result.Subnets)); err != nil {
		h.logs.Log(LogLevelError, compactLogScope, compactWriteFailedMessage)
		h.logf("WS compact/start 写入地址库失败: %s", sanitizeLogField(err.Error()))
		session.Update(func(s *task.Snapshot) {
			s.Phase = "精简失败"
			s.Message = compactWriteFailedMessage
		})
		return
	}
	finalizeCompact(session, len(result.Subnets))
	h.logs.Log(LogLevelInfo, compactLogScope, compactCompletedMessage)
}

// updateCompactProgress 写精简进度快照（轮次、本轮进度与累计命中数）。
//
// 经异步队列调用、不持有扫描进度锁；Percent 按当前轮 done/total 计算。
func updateCompactProgress(session *task.Session, pass, done, total, found int) {
	session.Update(func(s *task.Snapshot) {
		s.Phase = fmt.Sprintf("精简第 %d 轮", pass)
		s.Message = fmt.Sprintf("本轮 %d/%d，已命中 %d 个子网", done, total, found)
		s.Current = done
		s.Total = total
		s.Percent = percentOf(done, total)
		s.ResultCount = found
	})
}

// finalizeCompact 写精简完成快照（保留子网数）。
func finalizeCompact(session *task.Session, subnets int) {
	session.Update(func(s *task.Snapshot) {
		s.Phase = "精简完成"
		s.Message = fmt.Sprintf("精简完成，保留 %d 个 IPv4 子网", subnets)
		s.Current = subnets
		s.Total = subnets
		s.Percent = percentOf(subnets, subnets)
		s.ResultCount = subnets
	})
}

// failCompact 记录精简失败并写固定失败快照（详情仅写服务端日志）。
func (h *compactHandlers) failCompact(session *task.Session, err error) {
	h.logs.Log(LogLevelError, compactLogScope, compactFailedMessage)
	h.logf("WS compact/start 精简失败: %s", sanitizeLogField(err.Error()))
	session.Update(func(s *task.Snapshot) {
		s.Phase = "精简失败"
		s.Message = compactFailedMessage
	})
}

// decodeCompactPayload 解析 compact/start 的请求负载。
//
// 缺失或 JSON null 视为空负载；非法 JSON 或结构不匹配返回错误，调用方只记日志
// 且不启动任务。config 内容当前忽略。
func decodeCompactPayload(raw json.RawMessage) (compactRequestPayload, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return compactRequestPayload{}, nil
	}
	var payload compactRequestPayload
	if err := json.Unmarshal(trimmed, &payload); err != nil {
		return compactRequestPayload{}, fmt.Errorf("解析地址库精简请求负载失败: %w", err)
	}
	return payload, nil
}

// compactStartParams 构造精简任务的快照参数（不含敏感字段）。
func compactStartParams() map[string]any {
	return map[string]any{
		"threads":        compactThreads,
		"dialPort":       compactDialPort,
		"timeoutMs":      compactTimeout.Milliseconds(),
		"maxEmptyRounds": compactMaxEmptyRounds,
	}
}

// compactFileContent 把子网列表渲染为“每行一个子网、末尾换行”的物化内容。
func compactFileContent(subnets []string) []byte {
	return []byte(strings.Join(subnets, "\n") + "\n")
}
