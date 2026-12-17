package ws

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/runtimepath"
	"github.com/PoemMisty/CFData-WEB/internal/scan"
)

// compactTestEnv 聚合地址库精简处理器测试所需的实例与捕获器。
type compactTestEnv struct {
	// handlers 是被测处理器。
	handlers *compactHandlers
	// broadcaster 捕获全部广播。
	broadcaster *recordingBroadcaster
	// logs 是系统日志总线。
	logs *LogHub
	// store 是配置存储。
	store *config.Store
}

// logRecorder 串行记录注入的 logf 文本，供断言脱敏日志。
type logRecorder struct {
	mu    sync.Mutex
	lines []string
}

// logf 实现 compactHandlers.logf 形状。
func (r *logRecorder) logf(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines = append(r.lines, fmt.Sprintf(format, args...))
}

// snapshot 返回已记录日志副本。
func (r *logRecorder) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.lines...)
}

// newCompactTestEnv 构造精简处理器测试环境。
//
// 精简结果会写回运行基准目录下的 ips-v4.txt；通过 cleanupRuntimeFile 在用例结束
// 后清理，避免影响同包其它测试。
func newCompactTestEnv(t *testing.T) *compactTestEnv {
	t.Helper()
	return newCompactTestEnvWithLogf(t, nil)
}

// newCompactTestEnvWithLogf 同 newCompactTestEnv，但允许注入记录型 logf。
func newCompactTestEnvWithLogf(t *testing.T, logf func(string, ...any)) *compactTestEnv {
	t.Helper()
	cleanupRuntimeFile(t, officialIPsV4File)
	b := newRecordingBroadcaster(256)
	logs := NewLogHub(b, nil)
	store := config.NewStore(filepath.Join(t.TempDir(), "cfdata-config.json"), config.Default())
	ctrl := NewTaskController(nil, b, logs, nil)
	h := newCompactHandlers(ctrl, store, nil, logs, logf)
	return &compactTestEnv{handlers: h, broadcaster: b, logs: logs, store: store}
}

// waitingFor 在超时前轮询 cond，返回是否在期限内满足。
func waitingFor(timeout time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(time.Millisecond)
	}
	return cond()
}

// findLog 在已记录广播中查找匹配级别/scope/正文的 system/log。
func findLog(t *testing.T, b *recordingBroadcaster, level, scope, message string) bool {
	t.Helper()
	for _, env := range envelopesOfType(b, TypeSystemLog) {
		entry := decodeLogEnvelope(t, env)
		if entry.Level == level && entry.Scope == scope && entry.Message == message {
			return true
		}
	}
	return false
}

// envelopeIndexes 返回指定类型信封在全局广播序列中的下标（保持顺序）。
func envelopeIndexes(b *recordingBroadcaster, typ string) []int {
	b.mu.Lock()
	defer b.mu.Unlock()
	indexes := make([]int, 0, 4)
	for i, env := range b.envs {
		if env.Type == typ {
			indexes = append(indexes, i)
		}
	}
	return indexes
}

// TestCompactInvalidJSONDoesNotStart 验证非法负载只写脱敏日志、不启动任务。
func TestCompactInvalidJSONDoesNotStart(t *testing.T) {
	rec := &logRecorder{}
	env := newCompactTestEnvWithLogf(t, rec.logf)
	env.handlers.runCompact = func(context.Context, scan.CompactOptions) (scan.CompactResult, error) {
		t.Fatal("非法 JSON 不应调用精简")
		return scan.CompactResult{}, nil
	}
	// 请求 id 含换行，验证日志经 sanitizeLogField 清洗为单行。
	if err := env.handlers.handleStart(Envelope{ID: "id-1\n伪造行", Data: json.RawMessage(`{bad`)}); err != nil {
		t.Fatalf("handleStart 不应返回错误: %v", err)
	}
	if env.handlers.ctrl.AnyRunning() {
		t.Fatal("非法 JSON 不应启动任务")
	}
	lines := rec.snapshot()
	if len(lines) != 1 {
		t.Fatalf("应记录 1 条脱敏日志，实际 %d: %v", len(lines), lines)
	}
	if strings.ContainsAny(lines[0], "\r\n") {
		t.Fatalf("日志未被清洗为单行: %q", lines[0])
	}
	if !strings.Contains(lines[0], "compact/start") || !strings.Contains(lines[0], "解析地址库精简请求负载失败") {
		t.Fatalf("日志内容异常: %q", lines[0])
	}
}

// TestCompactPayloadShapes 验证合法/可忽略负载可启动，而字符串/数组负载被拒绝且只记日志。
//
// 契约：missing/null 视为空负载；`config` 原样解析但不使用，数字/null 等任意 JSON
// 值均可被 encoding/json 读入 json.RawMessage；未知字段被忽略。只有非法 JSON 或
// 非对象顶层值（字符串/数组）会解析失败。以下形状按该语义断言“启动”或“拒绝”。
func TestCompactPayloadShapes(t *testing.T) {
	for _, raw := range []string{`null`, `{}`, `{"config":123}`, `{"config":null}`, `{"unknown":1}`} {
		t.Run("接受 "+raw, func(t *testing.T) {
			rec := &logRecorder{}
			env := newCompactTestEnvWithLogf(t, rec.logf)
			started := make(chan struct{})
			env.handlers.runCompact = func(context.Context, scan.CompactOptions) (scan.CompactResult, error) {
				close(started)
				return scan.CompactResult{}, nil
			}
			if err := env.handlers.handleStart(Envelope{Data: json.RawMessage(raw)}); err != nil {
				t.Fatalf("%s 负载不应报错: %v", raw, err)
			}
			select {
			case <-started:
			case <-time.After(testWaitTimeout):
				t.Fatalf("%s 负载应启动任务", raw)
			}
			env.broadcaster.waitTypes(t, TypeTaskEnded)
			waitManagerIdle(t, env.handlers.ctrl.manager)
			if lines := rec.snapshot(); len(lines) != 0 {
				t.Fatalf("%s 负载不应写解析失败日志: %v", raw, lines)
			}
		})
	}

	for _, raw := range []string{`"str"`, `[1]`} {
		t.Run("拒绝 "+raw, func(t *testing.T) {
			rec := &logRecorder{}
			env := newCompactTestEnvWithLogf(t, rec.logf)
			env.handlers.runCompact = func(context.Context, scan.CompactOptions) (scan.CompactResult, error) {
				t.Fatal("非法负载不应调用精简")
				return scan.CompactResult{}, nil
			}
			if err := env.handlers.handleStart(Envelope{Data: json.RawMessage(raw)}); err != nil {
				t.Fatalf("handleStart 不应返回错误: %v", err)
			}
			if env.handlers.ctrl.AnyRunning() {
				t.Fatalf("%s 负载不应启动任务", raw)
			}
			if lines := rec.snapshot(); len(lines) != 1 {
				t.Fatalf("%s 应记录 1 条脱敏日志，实际 %d", raw, len(lines))
			}
		})
	}
}

// TestCompactDefaultSourceFor 断言默认 IPv4 来源与官方一致（文件/URL/缓存/注入 client）。
func TestCompactDefaultSourceFor(t *testing.T) {
	env := newCompactTestEnv(t)
	source, client := unwrapSourceWithClient(t, env.handlers.sourceFor(4))
	if source.LocalPath != officialIPsV4File || source.URL != officialIPsV4URL || !source.Cache {
		t.Fatalf("来源异常: %+v", source)
	}
	if source.Client == nil || client == nil {
		t.Fatal("默认来源应注入管理面 HTTP 客户端")
	}
	if source.Client != client {
		t.Fatal("内部来源与包装器应共享同一 client 以便关闭空闲连接")
	}
}

// TestCompactWritesSubnetsAndBroadcastsHits 验证成功时写回 ips-v4.txt 并广播命中。
func TestCompactWritesSubnetsAndBroadcastsHits(t *testing.T) {
	env := newCompactTestEnv(t)
	subnets := []string{"1.1.1.0/24", "2.2.2.0/24"}
	env.handlers.runCompact = func(_ context.Context, opts scan.CompactOptions) (scan.CompactResult, error) {
		if opts.Source == nil {
			t.Fatal("精简输入来源不应为空")
		}
		if opts.Threads != compactThreads || opts.Timeout != compactTimeout ||
			opts.DialPort != compactDialPort || opts.MaxEmptyRounds != compactMaxEmptyRounds {
			t.Fatalf("精简参数异常: %+v", opts)
		}
		if opts.OnProgress != nil {
			opts.OnProgress(1, 1, 2, 1)
		}
		if opts.OnHit != nil {
			opts.OnHit(1, "1.1.1.1")
			opts.OnHit(1, "2.2.2.2")
		}
		return scan.CompactResult{Subnets: subnets, Rounds: 1}, nil
	}
	if err := env.handlers.handleStart(Envelope{Data: json.RawMessage(`{"config":{}}`)}); err != nil {
		t.Fatalf("handleStart 不应返回错误: %v", err)
	}
	// 控制器先广播 task/ended 再广播 compact/complete，只等前者会偶发读到空 complete；
	// 必须在读取下标前等到两类结束事件都到齐。
	env.broadcaster.waitTypes(t, TypeTaskEnded, "compact/complete")
	waitManagerIdle(t, env.handlers.ctrl.manager)

	data, err := os.ReadFile(runtimepath.Resolve(officialIPsV4File))
	if err != nil {
		t.Fatalf("读取 ips-v4.txt 失败: %v", err)
	}
	if got, want := string(data), "1.1.1.0/24\n2.2.2.0/24\n"; got != want {
		t.Fatalf("ips-v4.txt = %q，期望 %q", got, want)
	}
	hits := envelopesOfType(env.broadcaster, TypeCompactHit)
	if len(hits) != 2 {
		t.Fatalf("compact/hit 数量 = %d，期望 2", len(hits))
	}
	var payload scanResultPayload
	if err := json.Unmarshal(hits[0].Data, &payload); err != nil {
		t.Fatalf("解析 compact/hit 失败: %v", err)
	}
	if payload.Result.IP != "1.1.1.1" || payload.Result.Port != compactDialPort {
		t.Fatalf("compact/hit 负载异常: %+v", payload.Result)
	}
	if !findLog(t, env.broadcaster, LogLevelInfo, compactLogScope, compactCompletedMessage) {
		t.Fatal("成功完成应写固定 info 日志")
	}
	// 进度信封应随任务下发（负载合法且 task/ended 前已 drain 队列）。
	if progress := envelopesOfType(env.broadcaster, "compact/progress"); len(progress) == 0 {
		t.Fatal("应广播至少一个 compact/progress 信封")
	}
	// 命中必须先于 task/ended 与 compact/complete 广播，避免前端先收到结束再补结果。
	hitsIdx := envelopeIndexes(env.broadcaster, TypeCompactHit)
	endedIdx := envelopeIndexes(env.broadcaster, TypeTaskEnded)
	completeIdx := envelopeIndexes(env.broadcaster, "compact/complete")
	if len(hitsIdx) != 2 || len(endedIdx) == 0 || len(completeIdx) == 0 {
		t.Fatalf("广播序列缺失: hits=%v ended=%v complete=%v", hitsIdx, endedIdx, completeIdx)
	}
	for _, hit := range hitsIdx {
		if hit >= endedIdx[0] || hit >= completeIdx[0] {
			t.Fatalf("compact/hit 下标 %d 未先于 task/ended(%d)/compact/complete(%d)", hit, endedIdx[0], completeIdx[0])
		}
	}
}

// TestCompactEmptyResultKeepsFile 验证零命中时保留原库并写固定 error 日志。
func TestCompactEmptyResultKeepsFile(t *testing.T) {
	env := newCompactTestEnv(t)
	writeRuntimeFile(t, officialIPsV4File, []byte("old\n"), 0o644)
	env.handlers.runCompact = func(context.Context, scan.CompactOptions) (scan.CompactResult, error) {
		return scan.CompactResult{}, nil
	}
	if err := env.handlers.handleStart(Envelope{}); err != nil {
		t.Fatalf("handleStart 不应返回错误: %v", err)
	}
	env.broadcaster.waitTypes(t, TypeTaskEnded)
	waitManagerIdle(t, env.handlers.ctrl.manager)

	data, err := os.ReadFile(runtimepath.Resolve(officialIPsV4File))
	if err != nil {
		t.Fatalf("读取 ips-v4.txt 失败: %v", err)
	}
	if string(data) != "old\n" {
		t.Fatalf("零命中原库不应被覆盖: %q", data)
	}
	if !findLog(t, env.broadcaster, LogLevelError, compactLogScope, compactEmptyMessage) {
		t.Fatal("零命中应写固定 error 日志")
	}
}

// TestCompactWriteFailureKeepsFile 验证写盘失败时保留原库并写固定 error 日志。
func TestCompactWriteFailureKeepsFile(t *testing.T) {
	env := newCompactTestEnv(t)
	writeRuntimeFile(t, officialIPsV4File, []byte("old\n"), 0o644)
	env.handlers.runCompact = func(context.Context, scan.CompactOptions) (scan.CompactResult, error) {
		return scan.CompactResult{Subnets: []string{"1.1.1.0/24"}}, nil
	}
	env.handlers.writeFile = func(string, []byte) error { return errors.New("disk full") }
	if err := env.handlers.handleStart(Envelope{}); err != nil {
		t.Fatalf("handleStart 不应返回错误: %v", err)
	}
	env.broadcaster.waitTypes(t, TypeTaskEnded)
	waitManagerIdle(t, env.handlers.ctrl.manager)

	data, err := os.ReadFile(runtimepath.Resolve(officialIPsV4File))
	if err != nil {
		t.Fatalf("读取 ips-v4.txt 失败: %v", err)
	}
	if string(data) != "old\n" {
		t.Fatalf("写盘失败时原库不应被覆盖: %q", data)
	}
	if !findLog(t, env.broadcaster, LogLevelError, compactLogScope, compactWriteFailedMessage) {
		t.Fatal("写盘失败应写固定 error 日志")
	}
}

// TestCompactCancelKeepsFile 验证任务取消时不写文件且写固定取消日志。
func TestCompactCancelKeepsFile(t *testing.T) {
	env := newCompactTestEnv(t)
	writeRuntimeFile(t, officialIPsV4File, []byte("old\n"), 0o644)
	started := make(chan struct{})
	env.handlers.runCompact = func(ctx context.Context, _ scan.CompactOptions) (scan.CompactResult, error) {
		close(started)
		<-ctx.Done()
		return scan.CompactResult{Subnets: []string{"1.1.1.0/24"}}, ctx.Err()
	}
	if err := env.handlers.handleStart(Envelope{}); err != nil {
		t.Fatalf("handleStart 不应返回错误: %v", err)
	}
	<-started
	env.handlers.ctrl.Stop(true)
	env.broadcaster.waitTypes(t, TypeTaskEnded)
	waitManagerIdle(t, env.handlers.ctrl.manager)

	data, err := os.ReadFile(runtimepath.Resolve(officialIPsV4File))
	if err != nil {
		t.Fatalf("读取 ips-v4.txt 失败: %v", err)
	}
	if string(data) != "old\n" {
		t.Fatalf("取消时原库不应被覆盖: %q", data)
	}
	if !findLog(t, env.broadcaster, LogLevelInfo, compactLogScope, compactCanceledMessage) {
		t.Fatal("取消应写固定 compact 日志")
	}
}

// TestCompactBusyLogs 验证已有任务运行时写固定 warn 日志且不启动新任务。
func TestCompactBusyLogs(t *testing.T) {
	env := newCompactTestEnv(t)
	block := make(chan struct{})
	env.handlers.runCompact = func(context.Context, scan.CompactOptions) (scan.CompactResult, error) {
		<-block
		return scan.CompactResult{}, nil
	}
	if err := env.handlers.handleStart(Envelope{}); err != nil {
		t.Fatalf("handleStart 不应返回错误: %v", err)
	}
	if !waitingFor(testWaitTimeout, env.handlers.ctrl.AnyRunning) {
		t.Fatal("首个精简任务未启动")
	}
	if err := env.handlers.handleStart(Envelope{}); err != nil {
		t.Fatalf("busy 时 handleStart 不应返回错误: %v", err)
	}
	entry := decodeLogEnvelope(t, env.broadcaster.waitType(t, TypeSystemLog))
	if entry.Level != LogLevelWarn || entry.Scope != compactLogScope || entry.Message != compactBusyMessage {
		t.Fatalf("busy 日志异常: %+v", entry)
	}
	close(block)
	waitManagerIdle(t, env.handlers.ctrl.manager)
}

// TestRegisterCompactHandlersValidation 验证注册参数校验与重复注册错误。
func TestRegisterCompactHandlersValidation(t *testing.T) {
	env := newCompactTestEnv(t)
	if err := RegisterCompactHandlers(nil, env.handlers.ctrl, env.store, nil, env.logs, nil); err == nil {
		t.Fatal("nil 注册表应返回错误")
	}
	if err := RegisterCompactHandlers(NewRegistry(), nil, env.store, nil, env.logs, nil); err == nil {
		t.Fatal("nil 控制器应返回错误")
	}
	if err := RegisterCompactHandlers(NewRegistry(), env.handlers.ctrl, nil, nil, env.logs, nil); err == nil {
		t.Fatal("nil 配置存储应返回错误")
	}

	reg := NewRegistry()
	if err := RegisterCompactHandlers(reg, env.handlers.ctrl, env.store, nil, env.logs, nil); err != nil {
		t.Fatalf("首次注册失败: %v", err)
	}
	if err := RegisterCompactHandlers(reg, env.handlers.ctrl, env.store, nil, env.logs, nil); err == nil {
		t.Fatal("重复注册应返回错误")
	}
}

// TestCompactRegistryDispatch 验证经 Registry.Dispatch 可走通 compact/start。
func TestCompactRegistryDispatch(t *testing.T) {
	env := newCompactTestEnv(t)
	started := make(chan struct{})
	env.handlers.runCompact = func(context.Context, scan.CompactOptions) (scan.CompactResult, error) {
		close(started)
		return scan.CompactResult{}, nil
	}
	reg := NewRegistry()
	if err := env.handlers.register(reg); err != nil {
		t.Fatalf("注册 compact/start 失败: %v", err)
	}
	if err := reg.Dispatch(context.Background(), nil, Envelope{Type: TypeCompactStart}); err != nil {
		t.Fatalf("Dispatch 失败: %v", err)
	}
	select {
	case <-started:
	case <-time.After(testWaitTimeout):
		t.Fatal("Dispatch 未启动精简任务")
	}
	env.broadcaster.waitTypes(t, TypeTaskEnded)
	waitManagerIdle(t, env.handlers.ctrl.manager)
}
