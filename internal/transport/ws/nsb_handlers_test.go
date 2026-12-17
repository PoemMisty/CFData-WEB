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
	"github.com/PoemMisty/CFData-WEB/internal/geo"
	"github.com/PoemMisty/CFData-WEB/internal/model"
	"github.com/PoemMisty/CFData-WEB/internal/netx"
	"github.com/PoemMisty/CFData-WEB/internal/runtimepath"
	"github.com/PoemMisty/CFData-WEB/internal/scan"
	"github.com/PoemMisty/CFData-WEB/internal/task"
)

// nsbTestEnv 聚合非标处理器测试所需的实例与捕获器。
type nsbTestEnv struct {
	// handlers 是被测非标处理器。
	handlers *nsbHandlers
	// store 是配置存储。
	store *config.Store
	// broadcaster 捕获全部广播。
	broadcaster *recordingBroadcaster
	// logs 是系统日志总线。
	logs *LogHub
}

// newNSBTestEnv 构造默认配置、记录型广播器与非标处理器，并替换外部依赖。
func newNSBTestEnv(t *testing.T) *nsbTestEnv {
	t.Helper()
	cleanupResultBase(t, config.Default().Output.Export.File)
	b := newRecordingBroadcaster(256)
	logs := NewLogHub(b, nil)
	store := config.NewStore(filepath.Join(t.TempDir(), "cfdata-config.json"), config.Default())
	ctrl := NewTaskController(nil, b, logs, nil)
	h := newNSBHandlers(ctrl, store, nil, logs, nil)
	defaultEndpoints := []scan.Endpoint{
		{Host: "1.1.1.1", Port: 443, OriginalInput: "1.1.1.1"},
		{Host: "2.2.2.2", Port: 443, OriginalInput: "2.2.2.2"},
	}
	h.loadEndpoints = func(context.Context, config.File, func(context.Context, string) ([]byte, error), func(string) ([]byte, error)) ([]scan.Endpoint, error) {
		return append([]scan.Endpoint(nil), defaultEndpoints...), nil
	}
	h.resolveEndpoints = func(_ context.Context, _ *netx.Dialer, eps []scan.Endpoint, _ int) ([]scan.Endpoint, error) {
		return append([]scan.Endpoint(nil), eps...), nil
	}
	h.loadLocations = func(context.Context, func(string, ...any)) scan.LocationLookup { return nil }
	h.dialerFor = func(config.File) *netx.Dialer { return netx.NewDialer(0, nil) }
	h.openASN = func(string) (*geo.ASNReader, error) { return nil, errors.New("测试环境无 ASN") }
	h.ensureASN = func(context.Context, string, func(context.Context, string) ([]byte, error)) error {
		return errors.New("测试环境禁用 ASN 下载")
	}
	h.fetchASN = func(context.Context, config.File, string) ([]byte, error) {
		return nil, errors.New("测试环境禁用 ASN 下载")
	}
	return &nsbTestEnv{handlers: h, store: store, broadcaster: b, logs: logs}
}

// waitNSBStartFailed 等待启动前失败的 system/log 与 nsb/start_failed 广播。
//
// 断言两者文案一致且等于期望的固定安全文案；loading 失败可能来自异步
// runStart，因此以广播记录等待而非轮询内部状态。
func waitNSBStartFailed(t *testing.T, env *nsbTestEnv, wantLevel, wantMessage string) Envelope {
	t.Helper()
	envs := env.broadcaster.waitTypes(t, TypeSystemLog, TypeNSBStartFailed)
	entry := decodeLogEnvelope(t, envs[TypeSystemLog])
	if entry.Level != wantLevel || entry.Scope != "nsb" || entry.Message != wantMessage {
		t.Fatalf("启动失败日志异常: got=%+v wantLevel=%s wantMessage=%q", entry, wantLevel, wantMessage)
	}
	var payload nsbStartFailedPayload
	if err := json.Unmarshal(envs[TypeNSBStartFailed].Data, &payload); err != nil {
		t.Fatalf("解析 nsb/start_failed 失败: %v", err)
	}
	if payload.Message != wantMessage {
		t.Fatalf("nsb/start_failed 文案 = %q, want %q", payload.Message, wantMessage)
	}
	return envs[TypeNSBStartFailed]
}

// assertStartFailedSafe 断言失败事件负载不泄露原始错误、路径或凭据片段。
func assertStartFailedSafe(t *testing.T, env Envelope, forbidden ...string) {
	t.Helper()
	raw := string(env.Data)
	for _, part := range forbidden {
		if strings.Contains(raw, part) {
			t.Fatalf("nsb/start_failed 泄露敏感片段 %q: %s", part, raw)
		}
	}
}

// fakeNSBRunner 是可控的 RunNSB 替身。
type fakeNSBRunner struct {
	// mu 保护全部字段。
	mu sync.Mutex
	// opts 是最近一次调用参数。
	opts scan.NSBOptions
	// results 是返回的命中结果。
	results []model.IPTestResult
	// progress 是依次触发的进度。
	progress [][2]int
	// failures 是触发的失败次数。
	failures int
	// err 是返回错误。
	err error
	// started 在 run 进入时关闭，供取消用例同步。
	started chan struct{}
	// block 为 true 时等待 ctx 取消后返回 ctx.Err()。
	block bool
}

// run 触发注入回调并返回预设结果。
func (f *fakeNSBRunner) run(ctx context.Context, opts scan.NSBOptions) ([]model.IPTestResult, error) {
	f.mu.Lock()
	f.opts = opts
	progress, failures, results, err, block, started := f.progress, f.failures, f.results, f.err, f.block, f.started
	f.mu.Unlock()
	if started != nil {
		close(started)
	}
	if block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	for _, item := range progress {
		if opts.OnProgress != nil {
			opts.OnProgress(item[0], item[1])
		}
	}
	for i := 0; i < failures; i++ {
		if opts.OnFailure != nil {
			opts.OnFailure(scan.Endpoint{Host: "2.2.2.2", Port: 443}, "reason", "detail")
		}
	}
	for _, res := range results {
		if opts.OnResult != nil {
			opts.OnResult(res)
		}
	}
	return results, err
}

// options 返回最近一次调用参数。
func (f *fakeNSBRunner) options() scan.NSBOptions {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.opts
}

// TestNSBStartFlow 验证成功启动后的 nsb/result、进度与完成快照。
func TestNSBStartFlow(t *testing.T) {
	env := newNSBTestEnv(t)
	result := model.IPTestResult{
		IP: "1.1.1.1", Port: 443, DataCenter: "HKG", Region: "Asia", City: "Hong Kong",
		Latency: "10ms", LossRate: 0.25, VisitScheme: "https", SpeedText: "5.00MB/s",
		SpeedTested: true, SpeedQualified: true, ASNNumber: "AS13335", ASNOrg: "Cloudflare",
	}
	runner := &fakeNSBRunner{results: []model.IPTestResult{result}, progress: [][2]int{{1, 2}, {2, 2}}, failures: 1}
	env.handlers.runNSB = runner.run
	payload := `{"config":{"nsb":{"threads":3,"tls":false,"delay":25,"dc":"HKG","resultLimit":7}}}`
	if err := env.handlers.handleStart(context.Background(), Envelope{Data: json.RawMessage(payload)}); err != nil {
		t.Fatalf("handleStart 不应返回错误: %v", err)
	}
	envs := env.broadcaster.waitTypes(t, TypeNSBResult, TypeNSBProgress, TypeNSBComplete, TypeTaskEnded, TypeNSBCSVHeader, TypeNSBCSVComplete)

	var csv model.CSVCompletePayload
	if err := json.Unmarshal(envs[TypeNSBCSVComplete].Data, &csv); err != nil {
		t.Fatalf("解析 nsb/csv_complete 失败: %v", err)
	}
	if csv.Status != "success" || csv.Message != nsbScanSavedMessage ||
		!strings.HasSuffix(csv.File, "-nsb.csv") || len(csv.Rows) != 1 || csv.QualifiedCount != 1 {
		t.Fatalf("非标扫描 CSV 事件异常: %+v", csv)
	}
	var csvHeader model.CSVHeaderPayload
	if err := json.Unmarshal(envs[TypeNSBCSVHeader].Data, &csvHeader); err != nil {
		t.Fatalf("解析 nsb/csv_header 失败: %v", err)
	}
	if csvHeader.File != csv.File || len(csvHeader.Rows) != 0 || len(csvHeader.Headers) != len(csv.Headers) {
		t.Fatalf("CSV 表头事件异常: %+v", csvHeader)
	}

	var resultPayload nsbResultPayload
	if err := json.Unmarshal(envs[TypeNSBResult].Data, &resultPayload); err != nil {
		t.Fatalf("解析 nsb/result 失败: %v", err)
	}
	got := resultPayload.Result
	if got.IP != "1.1.1.1" || got.Port != "443" || got.TLS != "true" || got.DC != "HKG" {
		t.Fatalf("结果字段异常: %+v", got)
	}
	if got.LossRate != "25%" || got.Speed != "5.00MB/s" || got.SpeedQualified != true ||
		got.ASNNumber != "AS13335" || got.ASNOrg != "Cloudflare" {
		t.Fatalf("结果格式/ASN 异常: %+v", got)
	}

	var progress taskSnapshotPayload
	if err := json.Unmarshal(envs[TypeNSBProgress].Data, &progress); err != nil {
		t.Fatalf("解析 nsb/progress 失败: %v", err)
	}
	if progress.Snapshot.Phase != "扫描中" && progress.Snapshot.Phase != "扫描完成" {
		t.Fatalf("进度阶段异常: %+v", progress.Snapshot)
	}

	var complete taskEndedPayload
	if err := json.Unmarshal(envs[TypeNSBComplete].Data, &complete); err != nil {
		t.Fatalf("解析 nsb/complete 失败: %v", err)
	}
	if complete.Snapshot.Phase != "扫描完成" || complete.Snapshot.ResultCount != 1 ||
		complete.Snapshot.ScanTotal != 2 || complete.Snapshot.ScanSuccess != 1 ||
		complete.Snapshot.ScanFailed != 1 {
		t.Fatalf("完成快照异常: %+v", complete.Snapshot)
	}

	// 成功扫描后共享 state 恰为本次命中结果（单条 IP=1.1.1.1），供 reallink 复用目标。
	if state := env.handlers.state.last(); len(state) != 1 || state[0].IP != "1.1.1.1" {
		t.Fatalf("成功扫描应写入共享 state，实际 %+v", state)
	}

	opts := runner.options()
	if opts.Threads != 3 || opts.TLS || opts.Delay != 25*time.Millisecond ||
		opts.TargetDC != "HKG" || opts.ResultLimit != 7 || len(opts.Endpoints) != 2 {
		t.Fatalf("任务参数未应用 config 覆盖: %+v", opts)
	}
	if env.store.Get().NSB.Threads != config.Default().NSB.Threads {
		t.Fatalf("config 覆盖不应写回 Store，threads=%d", env.store.Get().NSB.Threads)
	}
	waitManagerIdle(t, env.handlers.ctrl.manager)
}

// TestNSBStartValidationFailureLogs 验证校验失败写 error 日志、广播固定失败事件且不启动任务。
func TestNSBStartValidationFailureLogs(t *testing.T) {
	env := newNSBTestEnv(t)
	if err := env.handlers.handleStart(context.Background(), Envelope{Data: json.RawMessage(`{"config":{"nsb":{"threads":0}}}`)}); err != nil {
		t.Fatalf("校验失败不应返回错误: %v", err)
	}
	waitNSBStartFailed(t, env, LogLevelError, nsbValidateMessage)
	if env.handlers.ctrl.AnyRunning() || env.handlers.starting.Load() {
		t.Fatal("校验失败不应启动任务或残留 starting")
	}
}

// TestNSBStartDecodeAndMergeFailureBroadcast 验证负载解析与 config 合并失败均写固定安全提示。
func TestNSBStartDecodeAndMergeFailureBroadcast(t *testing.T) {
	cases := []struct {
		name string
		data json.RawMessage
	}{
		{name: "负载非法 JSON", data: json.RawMessage("{bad /secret/token=abc")},
		{name: "config 非对象", data: json.RawMessage(`{"config":[]}`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newNSBTestEnv(t)
			env.handlers.state.set([]model.IPTestResult{{IP: "9.9.9.9", Port: 443}})
			if err := env.handlers.handleStart(context.Background(), Envelope{ID: "id-1", Data: tc.data}); err != nil {
				t.Fatalf("解析/合并失败不应返回错误: %v", err)
			}
			failed := waitNSBStartFailed(t, env, LogLevelError, nsbRequestInvalidMessage)
			assertStartFailedSafe(t, failed, "/secret", "token=abc")
			if env.handlers.ctrl.AnyRunning() || env.handlers.starting.Load() {
				t.Fatal("解析/合并失败不应启动任务或残留 starting")
			}
			if got := env.handlers.state.last(); len(got) != 1 || got[0].IP != "9.9.9.9" {
				t.Fatalf("失败不应改写共享 state: %+v", got)
			}
		})
	}
}

// TestNSBStartEmptyInputWarns 验证空输入写 warn、广播固定失败事件且不启动任务。
func TestNSBStartEmptyInputWarns(t *testing.T) {
	env := newNSBTestEnv(t)
	env.handlers.loadEndpoints = func(context.Context, config.File, func(context.Context, string) ([]byte, error), func(string) ([]byte, error)) ([]scan.Endpoint, error) {
		return nil, nil
	}
	called := false
	env.handlers.runNSB = func(context.Context, scan.NSBOptions) ([]model.IPTestResult, error) {
		called = true
		return nil, nil
	}
	if err := env.handlers.handleStart(context.Background(), Envelope{}); err != nil {
		t.Fatalf("handleStart 不应返回错误: %v", err)
	}
	waitNSBStartFailed(t, env, LogLevelWarn, nsbNoInputMessage)
	// 广播发生在 runStart 内而 starting 在 defer 复位，先等待复位再断言避免竞态。
	waitNSBStartingReset(t, env)
	if called || env.handlers.ctrl.AnyRunning() || env.handlers.starting.Load() {
		t.Fatal("空输入不应启动任务或残留 starting")
	}
}

// TestNSBStartLoadErrorLogs 验证加载失败写固定事件、不泄露原始错误、不启动任务且不改写 state。
func TestNSBStartLoadErrorLogs(t *testing.T) {
	env := newNSBTestEnv(t)
	initial := []model.IPTestResult{{IP: "9.9.9.9", Port: 443}}
	env.handlers.state.set(initial)
	env.handlers.loadEndpoints = func(context.Context, config.File, func(context.Context, string) ([]byte, error), func(string) ([]byte, error)) ([]scan.Endpoint, error) {
		return nil, errors.New("读取失败 https://user:secret@example.com/secret?token=abc")
	}
	if err := env.handlers.handleStart(context.Background(), Envelope{}); err != nil {
		t.Fatalf("handleStart 不应返回错误: %v", err)
	}
	failed := waitNSBStartFailed(t, env, LogLevelError, nsbLoadFailedMessage)
	assertStartFailedSafe(t, failed, "user", "secret", "token", "/secret", "example.com")
	// 广播发生在 notify 内而 starting 在 runStart 的 defer 复位，需等待避免竞态误判。
	waitNSBStartingReset(t, env)
	if env.handlers.ctrl.AnyRunning() {
		t.Fatal("加载失败不应启动任务")
	}
	// 失败路径不得整体替换共享 state。
	if got := env.handlers.state.last(); len(got) != 1 || got[0].IP != "9.9.9.9" {
		t.Fatalf("加载失败不应改写共享 state: %+v", got)
	}
}

// TestNSBStartLoadPanicRecovered 验证加载 seam panic 被 runStart 捕获，不冒泡打挂
// 进程，广播固定安全失败提示、不启动任务、starting 标记复位。
func TestNSBStartLoadPanicRecovered(t *testing.T) {
	env := newNSBTestEnv(t)
	env.handlers.loadEndpoints = func(context.Context, config.File, func(context.Context, string) ([]byte, error), func(string) ([]byte, error)) ([]scan.Endpoint, error) {
		panic("boom /secret/path token=abc")
	}
	if err := env.handlers.handleStart(context.Background(), Envelope{}); err != nil {
		t.Fatalf("handleStart 不应返回错误: %v", err)
	}
	failed := waitNSBStartFailed(t, env, LogLevelError, nsbLoadFailedMessage)
	assertStartFailedSafe(t, failed, "boom", "/secret", "token=abc")
	waitNSBStartingReset(t, env)
	if env.handlers.ctrl.AnyRunning() {
		t.Fatal("panic 不应启动任务")
	}
}

// TestNSBStartResolveErrorLogs 验证域名解析失败写固定事件、不泄露错误且不启动任务。
func TestNSBStartResolveErrorLogs(t *testing.T) {
	env := newNSBTestEnv(t)
	env.handlers.resolveEndpoints = func(context.Context, *netx.Dialer, []scan.Endpoint, int) ([]scan.Endpoint, error) {
		return nil, errors.New("解析失败 https://user:secret@example.com?token=abc")
	}
	if err := env.handlers.handleStart(context.Background(), Envelope{}); err != nil {
		t.Fatalf("handleStart 不应返回错误: %v", err)
	}
	failed := waitNSBStartFailed(t, env, LogLevelError, nsbResolveFailedMessage)
	assertStartFailedSafe(t, failed, "user", "secret", "token", "example.com")
	// 广播发生在 notify 内而 starting 在 runStart 的 defer 复位，需等待避免竞态误判。
	waitNSBStartingReset(t, env)
	if env.handlers.ctrl.AnyRunning() {
		t.Fatal("解析失败不应启动任务")
	}
}

// TestNSBStartResolvedEmptyWarns 验证解析结果为空写固定 warn 事件且不启动任务。
func TestNSBStartResolvedEmptyWarns(t *testing.T) {
	env := newNSBTestEnv(t)
	env.handlers.resolveEndpoints = func(context.Context, *netx.Dialer, []scan.Endpoint, int) ([]scan.Endpoint, error) {
		return nil, nil
	}
	if err := env.handlers.handleStart(context.Background(), Envelope{}); err != nil {
		t.Fatalf("handleStart 不应返回错误: %v", err)
	}
	waitNSBStartFailed(t, env, LogLevelWarn, nsbNoInputMessage)
	// 广播发生在 runStart 内而 starting 在 defer 复位，先等待复位再断言避免竞态。
	waitNSBStartingReset(t, env)
	if env.handlers.ctrl.AnyRunning() || env.handlers.starting.Load() {
		t.Fatal("解析为空不应启动任务或残留 starting")
	}
}

// TestNSBStartCtrlStartFalseBroadcastsBusy 验证 ctrl.Start 返回 false 时广播固定 busy 事件。
func TestNSBStartCtrlStartFalseBroadcastsBusy(t *testing.T) {
	env := newNSBTestEnv(t)
	// 构造“登记窗口”竞争：AnyRunning 为 false，但控制器 starting 已置位，
	// 使 runStart 末尾 ctrl.Start 返回 false。
	env.handlers.ctrl.mu.Lock()
	env.handlers.ctrl.starting = true
	env.handlers.ctrl.mu.Unlock()
	defer func() {
		env.handlers.ctrl.mu.Lock()
		env.handlers.ctrl.starting = false
		env.handlers.ctrl.mu.Unlock()
	}()
	if err := env.handlers.handleStart(context.Background(), Envelope{}); err != nil {
		t.Fatalf("handleStart 不应返回错误: %v", err)
	}
	waitNSBStartFailed(t, env, LogLevelWarn, nsbBusyMessage)
	waitNSBStartingReset(t, env)
	if env.handlers.ctrl.AnyRunning() {
		t.Fatal("ctrl.Start false 后不应运行任务")
	}
}

// TestNSBStartBusyKeepsCurrent 验证 busy 时写 warn 日志与事件且不破坏当前任务。
func TestNSBStartBusyKeepsCurrent(t *testing.T) {
	env := newNSBTestEnv(t)
	release := make(chan struct{})
	if !env.handlers.ctrl.Start(context.Background(), "当前任务", "official", nil, func(context.Context, *task.Session) {
		<-release
	}) {
		t.Fatal("预置任务 Start 应成功")
	}
	// busy 判定必须发生在加载之前：加载回调不应被调用。
	loadCalled := false
	env.handlers.loadEndpoints = func(context.Context, config.File, func(context.Context, string) ([]byte, error), func(string) ([]byte, error)) ([]scan.Endpoint, error) {
		loadCalled = true
		return nil, errors.New("不应加载")
	}
	if err := env.handlers.handleStart(context.Background(), Envelope{}); err != nil {
		t.Fatalf("busy 时 handleStart 不应返回错误: %v", err)
	}
	if loadCalled {
		t.Fatal("busy 时不应触发输入加载")
	}
	waitNSBStartFailed(t, env, LogLevelWarn, nsbBusyMessage)
	snapshot, ok := env.handlers.ctrl.Snapshot()
	if !ok || snapshot.Label != "当前任务" {
		t.Fatalf("busy 不应替换当前任务: ok=%t snapshot=%+v", ok, snapshot)
	}
	close(release)
	waitManagerIdle(t, env.handlers.ctrl.manager)
}

// TestNSBStartCancel 验证取消后不写失败快照、不发结果且任务正常结束。
func TestNSBStartCancel(t *testing.T) {
	env := newNSBTestEnv(t)
	started := make(chan struct{})
	env.handlers.runNSB = (&fakeNSBRunner{block: true, started: started}).run
	if err := env.handlers.handleStart(context.Background(), Envelope{}); err != nil {
		t.Fatalf("handleStart 不应返回错误: %v", err)
	}
	select {
	case <-started:
	case <-time.After(testWaitTimeout):
		t.Fatal("runNSB 未启动")
	}
	env.handlers.ctrl.Stop(false)
	envs := env.broadcaster.waitTypes(t, TypeNSBComplete, TypeTaskEnded)
	var complete taskEndedPayload
	if err := json.Unmarshal(envs[TypeNSBComplete].Data, &complete); err != nil {
		t.Fatalf("解析 nsb/complete 失败: %v", err)
	}
	if complete.Outcome != task.OutcomeStopped.String() || complete.Snapshot.Phase == "扫描失败" {
		t.Fatalf("取消结束快照异常: %+v", complete)
	}
	for _, env := range envs {
		_ = env
	}
	deadline := time.After(testWaitTimeout)
	for {
		types := envelopeTypesSnapshot(env.broadcaster)
		found := false
		for _, typ := range types {
			if typ == TypeNSBResult {
				found = true
			}
		}
		if found {
			t.Fatal("取消不应广播 nsb/result")
		}
		if len(types) > 0 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("等待广播超时")
		default:
			time.Sleep(5 * time.Millisecond)
		}
	}
	waitManagerIdle(t, env.handlers.ctrl.manager)
	// 取消路径不得写入共享 state。
	if got := env.handlers.state.last(); len(got) != 0 {
		t.Fatalf("取消不应写入共享 state: %+v", got)
	}
}

// TestNSBStartCancelledContextSkips 验证连接已取消时不加载、不启动任务且不广播失败事件。
func TestNSBStartCancelledContextSkips(t *testing.T) {
	env := newNSBTestEnv(t)
	loadCalled := false
	env.handlers.loadEndpoints = func(context.Context, config.File, func(context.Context, string) ([]byte, error), func(string) ([]byte, error)) ([]scan.Endpoint, error) {
		loadCalled = true
		return nil, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := env.handlers.handleStart(ctx, Envelope{}); err != nil {
		t.Fatalf("已取消连接不应返回错误: %v", err)
	}
	if loadCalled || env.handlers.ctrl.AnyRunning() || env.broadcaster.count() != 0 {
		t.Fatalf("已取消连接不应加载、启动任务或广播事件: load=%t running=%t events=%d", loadCalled, env.handlers.ctrl.AnyRunning(), env.broadcaster.count())
	}
}

// TestNSBStartConnCancelDuringLoadIsSilent 验证加载中连接取消时静默放弃，不广播失败提示。
func TestNSBStartConnCancelDuringLoadIsSilent(t *testing.T) {
	env := newNSBTestEnv(t)
	entered := make(chan struct{})
	env.handlers.loadEndpoints = func(ctx context.Context, _ config.File, _ func(context.Context, string) ([]byte, error), _ func(string) ([]byte, error)) ([]scan.Endpoint, error) {
		close(entered)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := env.handlers.handleStart(ctx, Envelope{}); err != nil {
		t.Fatalf("handleStart 不应返回错误: %v", err)
	}
	select {
	case <-entered:
	case <-time.After(testWaitTimeout):
		t.Fatal("加载未开始")
	}
	cancel()
	waitNSBStartingReset(t, env)
	if env.broadcaster.count() != 0 || env.handlers.ctrl.AnyRunning() {
		t.Fatalf("连接取消期间加载失败应静默: events=%d running=%t", env.broadcaster.count(), env.handlers.ctrl.AnyRunning())
	}
}

// TestNSBStartLoadDeadlineGuardSkipsStart 验证加载超时后即使 seam 忽略取消并返回成功，
// 也由 loadCtx.Err() 守卫广播固定加载失败提示，不启动任务并复位 starting。
func TestNSBStartLoadDeadlineGuardSkipsStart(t *testing.T) {
	env := newNSBTestEnv(t)
	env.handlers.inputTimeout = 20 * time.Millisecond
	env.handlers.loadEndpoints = func(ctx context.Context, _ config.File, _ func(context.Context, string) ([]byte, error), _ func(string) ([]byte, error)) ([]scan.Endpoint, error) {
		// 故意等待超时后仍返回成功，模拟忽略 ctx 的异常 seam。
		<-ctx.Done()
		return []scan.Endpoint{{Host: "1.1.1.1", Port: 443, OriginalInput: "1.1.1.1"}}, nil
	}
	runCalled := false
	env.handlers.runNSB = func(context.Context, scan.NSBOptions) ([]model.IPTestResult, error) {
		runCalled = true
		return nil, nil
	}
	if err := env.handlers.handleStart(context.Background(), Envelope{}); err != nil {
		t.Fatalf("handleStart 不应返回错误: %v", err)
	}
	waitNSBStartFailed(t, env, LogLevelError, nsbLoadFailedMessage)
	waitNSBStartingReset(t, env)
	if runCalled || env.handlers.ctrl.AnyRunning() {
		t.Fatalf("加载超时后不应启动任务: run=%t running=%t", runCalled, env.handlers.ctrl.AnyRunning())
	}
}

// waitNSBStartingReset 等待 runStart 的 starting 标记复位；超时即失败。
func waitNSBStartingReset(t *testing.T, env *nsbTestEnv) {
	t.Helper()
	deadline := time.After(testWaitTimeout)
	for env.handlers.starting.Load() {
		select {
		case <-deadline:
			t.Fatal("starting 标记未复位")
		default:
			time.Sleep(5 * time.Millisecond)
		}
	}
}

// TestNSBStartedTaskOutlivesConnection 验证扫描启动后取消连接 ctx 不会取消任务。
//
// 加载阶段可随连接取消，但任务父 ctx 必须是脱离连接的 context.Background()；
// 否则浏览器关闭/刷新会中断扫描，与 official/speed 行为不一致。
func TestNSBStartedTaskOutlivesConnection(t *testing.T) {
	env := newNSBTestEnv(t)
	taskCtxCh := make(chan context.Context, 1)
	release := make(chan struct{})
	finished := make(chan error, 1)
	env.handlers.runNSB = func(ctx context.Context, _ scan.NSBOptions) ([]model.IPTestResult, error) {
		taskCtxCh <- ctx
		<-release
		finished <- ctx.Err()
		return nil, nil
	}

	connCtx, cancel := context.WithCancel(context.Background())
	if err := env.handlers.handleStart(connCtx, Envelope{}); err != nil {
		t.Fatalf("handleStart 不应返回错误: %v", err)
	}
	var taskCtx context.Context
	select {
	case taskCtx = <-taskCtxCh:
	case <-time.After(testWaitTimeout):
		t.Fatal("非标任务未启动")
	}
	if taskCtx.Err() != nil {
		t.Fatalf("任务启动时 ctx 已取消: %v", taskCtx.Err())
	}

	// 模拟浏览器关闭/断线：任务不应随连接取消。
	cancel()
	select {
	case <-taskCtx.Done():
		t.Fatalf("连接取消不应取消已启动任务: %v", taskCtx.Err())
	case <-time.After(50 * time.Millisecond):
	}
	if !env.handlers.ctrl.AnyRunning() {
		t.Fatal("连接取消后非标任务应仍在运行")
	}

	close(release)
	select {
	case err := <-finished:
		if err != nil {
			t.Fatalf("任务 ctx 被连接取消: %v", err)
		}
	case <-time.After(testWaitTimeout):
		t.Fatal("释放后任务未结束")
	}
	waitManagerIdle(t, env.handlers.ctrl.manager)
}

// TestNSBStartMixedTooLargeReadable 验证超过 8 MiB 的 mixed 写可读校验日志且不启动任务。
func TestNSBStartMixedTooLargeReadable(t *testing.T) {
	env := newNSBTestEnv(t)
	loadCalled := false
	env.handlers.loadEndpoints = func(context.Context, config.File, func(context.Context, string) ([]byte, error), func(string) ([]byte, error)) ([]scan.Endpoint, error) {
		loadCalled = true
		return nil, nil
	}
	oversized := strings.Repeat("1.1.1.1\n", (config.NSBMixedMaxBytes/8)+1)
	raw, err := json.Marshal(map[string]any{"config": map[string]any{"nsb": map[string]any{"mixed": oversized}}})
	if err != nil {
		t.Fatalf("构造负载失败: %v", err)
	}
	if err := env.handlers.handleStart(context.Background(), Envelope{Data: raw}); err != nil {
		t.Fatalf("超限 mixed 不应返回错误: %v", err)
	}
	waitNSBStartFailed(t, env, LogLevelError, nsbValidateMessage)
	if loadCalled || env.handlers.ctrl.AnyRunning() || env.handlers.starting.Load() {
		t.Fatal("超限 mixed 不应加载、启动任务或残留 starting")
	}
}

// TestNSBStartConcurrentSecondIsBusy 验证加载进行中再次 nsb/start 只写 busy，不重复加载。
func TestNSBStartConcurrentSecondIsBusy(t *testing.T) {
	env := newNSBTestEnv(t)
	gate := make(chan struct{})
	loadCalls := 0
	env.handlers.loadEndpoints = func(context.Context, config.File, func(context.Context, string) ([]byte, error), func(string) ([]byte, error)) ([]scan.Endpoint, error) {
		loadCalls++
		<-gate
		return nil, nil
	}
	if err := env.handlers.handleStart(context.Background(), Envelope{}); err != nil {
		t.Fatalf("首次 handleStart 不应返回错误: %v", err)
	}
	if err := env.handlers.handleStart(context.Background(), Envelope{}); err != nil {
		t.Fatalf("第二次 handleStart 不应返回错误: %v", err)
	}
	waitNSBStartFailed(t, env, LogLevelWarn, nsbBusyMessage)
	close(gate)
	waitNSBStartingReset(t, env)
	if loadCalls != 1 {
		t.Fatalf("加载次数 = %d, want 1", loadCalls)
	}
}

// TestMergeNSBConfig 覆盖局部配置合并的成功/失败与部分字段分支。
func TestMergeNSBConfig(t *testing.T) {
	base := config.Default()
	if got, err := mergeNSBConfig(base, nil); err != nil || got != base {
		t.Fatalf("缺失 config 应返回原值: err=%v got=%+v", err, got)
	}
	if got, err := mergeNSBConfig(base, json.RawMessage("null")); err != nil || got != base {
		t.Fatalf("null config 应返回原值: err=%v got=%+v", err, got)
	}
	if _, err := mergeNSBConfig(base, json.RawMessage("{bad")); err == nil {
		t.Fatal("坏 JSON 应报错")
	}
	if _, err := mergeNSBConfig(base, json.RawMessage(`[]`)); err == nil {
		t.Fatal("config 非对象应报错")
	}

	full := json.RawMessage(`{"nsb":{"file":"/tmp/a","sourceURL":"https://x","mixed":"1.1.1.1","fallbackPort":8443,"threads":7,"delay":25,"dc":"HKG","tls":false,"compact":false,"relink":false,"relinkHost":"probe.x","resultLimit":9,"speed":{"url":"https://s","threads":2,"minMB":1.5,"limit":3}}}`)
	merged, err := mergeNSBConfig(base, full)
	if err != nil {
		t.Fatalf("合并完整配置失败: %v", err)
	}
	nsb := merged.NSB
	if nsb.File != "/tmp/a" || nsb.SourceURL != "https://x" || nsb.Mixed != "1.1.1.1" ||
		nsb.FallbackPort != 8443 || nsb.Threads != 7 || nsb.Delay != 25 || nsb.DC != "HKG" ||
		nsb.TLS || nsb.Compact || nsb.Relink || nsb.RelinkHost != "probe.x" || nsb.ResultLimit != 9 {
		t.Fatalf("nsb 覆盖未生效: %+v", nsb)
	}
	if nsb.Speed.URL != "https://s" || nsb.Speed.Threads != 2 || nsb.Speed.MinMB != 1.5 || nsb.Speed.Limit != 3 {
		t.Fatalf("speed 覆盖未生效: %+v", nsb.Speed)
	}
	if merged.Official != base.Official || merged.Output != base.Output || merged.Network != base.Network {
		t.Fatal("不应覆盖非 nsb 字段")
	}

	partial := json.RawMessage(`{"nsb":{"threads":5}}`)
	got, err := mergeNSBConfig(base, partial)
	if err != nil {
		t.Fatalf("部分覆盖失败: %v", err)
	}
	if got.NSB.Threads != 5 || got.NSB.Mixed != base.NSB.Mixed ||
		got.NSB.Speed != base.NSB.Speed || got.NSB.TLS != base.NSB.TLS {
		t.Fatalf("部分覆盖误改其它字段: %+v", got.NSB)
	}
}

// TestDecodeNSBPayload 覆盖缺失/null/合法/非法负载。
func TestDecodeNSBPayload(t *testing.T) {
	for _, raw := range []string{"", "null"} {
		payload, err := decodeNSBPayload(json.RawMessage(raw))
		if err != nil || len(payload.Config) != 0 {
			t.Fatalf("空负载解析异常: raw=%q err=%v payload=%+v", raw, err, payload)
		}
	}
	if _, err := decodeNSBPayload(json.RawMessage("{bad")); err == nil {
		t.Fatal("坏 JSON 应报错")
	}
	if _, err := decodeNSBPayload(json.RawMessage(`[]`)); err == nil {
		t.Fatal("非对象负载应报错")
	}
	payload, err := decodeNSBPayload(json.RawMessage(`{"config":{"nsb":{"threads":3}}}`))
	if err != nil || len(payload.Config) == 0 {
		t.Fatalf("合法负载解析异常: err=%v payload=%+v", err, payload)
	}
}

// TestOpenNSBAsnDegrades 验证 ASN 缺失时降级为 nil 且不 panic。
func TestOpenNSBAsnDegrades(t *testing.T) {
	env := newNSBTestEnv(t)
	asn, closeASN := env.handlers.openNSBAsn(context.Background(), config.Default())
	if asn != nil {
		t.Fatalf("ASN 缺失应返回 nil，实际 %+v", asn)
	}
	closeASN()
}

// TestOpenNSBAsnLogsOnce 验证两个候选路径都无法打开时只打印一条汇总告警。
func TestOpenNSBAsnLogsOnce(t *testing.T) {
	env := newNSBTestEnv(t)
	var logs []string
	env.handlers.logf = func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	}
	asn, closeASN := env.handlers.openNSBAsn(context.Background(), config.Default())
	closeASN()
	if asn != nil {
		t.Fatalf("ASN 缺失应返回 nil，实际 %+v", asn)
	}
	if len(logs) != 1 {
		t.Fatalf("ASN 缺失应只打印一条告警，实际 %d 条: %v", len(logs), logs)
	}
	if !strings.Contains(logs[0], "assets/") || !strings.Contains(logs[0], geo.DefaultASNFilename) {
		t.Fatalf("汇总告警应包含两个候选解析路径: %q", logs[0])
	}
}

// TestOpenNSBAsnDownloadsWhenCacheMissing 验证缓存缺失时经 fake seam 下载并打开缓存路径。
func TestOpenNSBAsnDownloadsWhenCacheMissing(t *testing.T) {
	env := newNSBTestEnv(t)
	var logs []string
	env.handlers.logf = func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	}
	assetPath := runtimepath.Resolve("assets/" + geo.DefaultASNFilename)
	cachePath := runtimepath.Resolve(geo.DefaultASNFilename)
	downloaded := false
	var opened []string
	env.handlers.openASN = func(path string) (*geo.ASNReader, error) {
		opened = append(opened, path)
		if path == cachePath && downloaded {
			return &geo.ASNReader{}, nil
		}
		return nil, fmt.Errorf("不存在: %w", os.ErrNotExist)
	}
	var ensurePath string
	var downloadedURL string
	env.handlers.ensureASN = func(ctx context.Context, path string, fetch func(context.Context, string) ([]byte, error)) error {
		ensurePath = path
		data, err := fetch(ctx, geo.DefaultASNDownloadURL)
		if err != nil {
			return err
		}
		if len(data) == 0 {
			return errors.New("empty")
		}
		downloaded = true
		return nil
	}
	env.handlers.fetchASN = func(_ context.Context, _ config.File, url string) ([]byte, error) {
		downloadedURL = url
		return []byte("fake-mmdb"), nil
	}
	asn, closeASN := env.handlers.openNSBAsn(context.Background(), config.Default())
	closeASN()
	if asn == nil {
		t.Fatal("下载成功后应返回非 nil reader")
	}
	if ensurePath != geo.DefaultASNFilename {
		t.Fatalf("下载目标 = %q，期望缓存文件名 %q", ensurePath, geo.DefaultASNFilename)
	}
	if downloadedURL != geo.DefaultASNDownloadURL {
		t.Fatalf("下载 URL = %q，期望 %q", downloadedURL, geo.DefaultASNDownloadURL)
	}
	if len(opened) != 3 || opened[0] != assetPath || opened[1] != cachePath || opened[2] != cachePath {
		t.Fatalf("打开路径应经 runtimepath.Resolve 且顺序正确: %v", opened)
	}
	if len(logs) != 1 || !strings.Contains(logs[0], "不存在") || !strings.Contains(logs[0], "正在下载") {
		t.Fatalf("下载前应输出一条清晰提示: %v", logs)
	}
}

// TestOpenNSBAsnDownloadFailureRedacted 验证下载失败降级 nil 且日志脱敏 userinfo。
func TestOpenNSBAsnDownloadFailureRedacted(t *testing.T) {
	env := newNSBTestEnv(t)
	var logs []string
	env.handlers.logf = func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	}
	env.handlers.openASN = func(string) (*geo.ASNReader, error) {
		return nil, fmt.Errorf("不存在: %w", os.ErrNotExist)
	}
	env.handlers.ensureASN = func(ctx context.Context, _ string, fetch func(context.Context, string) ([]byte, error)) error {
		_, err := fetch(ctx, geo.DefaultASNDownloadURL)
		return err
	}
	env.handlers.fetchASN = func(context.Context, config.File, string) ([]byte, error) {
		return nil, errors.New("下载失败 https://user:secret@proxy.example/x")
	}
	asn, closeASN := env.handlers.openNSBAsn(context.Background(), config.Default())
	closeASN()
	if asn != nil {
		t.Fatal("下载失败应降级为 nil")
	}
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, "自动下载失败") || !strings.Contains(joined, "候选") {
		t.Fatalf("应包含下载失败与候选路径汇总: %q", joined)
	}
	for _, secret := range []string{"user:secret", "secret@"} {
		if strings.Contains(joined, secret) {
			t.Fatalf("日志泄露 userinfo %q: %q", secret, joined)
		}
	}
}

// TestOpenNSBAsnCacheExistsNoDownload 验证缓存已存在但损坏时不重下、不覆盖。
func TestOpenNSBAsnCacheExistsNoDownload(t *testing.T) {
	env := newNSBTestEnv(t)
	var logs []string
	env.handlers.logf = func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	}
	env.handlers.openASN = func(string) (*geo.ASNReader, error) {
		return nil, errors.New("invalid mmdb")
	}
	env.handlers.ensureASN = func(context.Context, string, func(context.Context, string) ([]byte, error)) error {
		t.Fatal("缓存损坏时不应触发下载")
		return nil
	}
	asn, closeASN := env.handlers.openNSBAsn(context.Background(), config.Default())
	closeASN()
	if asn != nil {
		t.Fatal("缓存损坏应返回 nil")
	}
	if len(logs) != 1 || strings.Contains(logs[0], "正在下载") {
		t.Fatalf("损坏缓存应仅输出一条汇总告警: %v", logs)
	}
}

// TestOpenNSBAsnDownloadCanceled 验证任务 ctx 取消可中止下载并降级 nil。
func TestOpenNSBAsnDownloadCanceled(t *testing.T) {
	env := newNSBTestEnv(t)
	env.handlers.openASN = func(string) (*geo.ASNReader, error) {
		return nil, fmt.Errorf("不存在: %w", os.ErrNotExist)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	sawCanceled := false
	env.handlers.ensureASN = func(ctx context.Context, _ string, fetch func(context.Context, string) ([]byte, error)) error {
		_, err := fetch(ctx, geo.DefaultASNDownloadURL)
		return err
	}
	env.handlers.fetchASN = func(ctx context.Context, _ config.File, _ string) ([]byte, error) {
		select {
		case <-ctx.Done():
			sawCanceled = true
			return nil, ctx.Err()
		default:
			return []byte("unexpected"), nil
		}
	}
	asn, closeASN := env.handlers.openNSBAsn(ctx, config.Default())
	closeASN()
	if asn != nil {
		t.Fatal("取消下载应降级为 nil")
	}
	if !sawCanceled {
		t.Fatal("fetch 应观察到已取消的 ctx")
	}
}

// TestNSBResultPayloadJSON 验证 nsb/result 使用完整消息而非精简版。
func TestNSBResultPayloadJSON(t *testing.T) {
	payload := nsbResultPayload{Result: (&model.IPTestResult{
		IP: "1.1.1.1", Port: 443, DataCenter: "HKG", VisitScheme: "https",
		SNI: "sni.example", HTTPVersion: "2", Kex: "X25519",
	}).ToNSBMessage()}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("序列化失败: %v", err)
	}
	for _, key := range []string{`"sni"`, `"httpVersion"`, `"kex"`} {
		if !strings.Contains(string(raw), key) {
			t.Fatalf("完整消息缺少字段 %s: %s", key, raw)
		}
	}
}
