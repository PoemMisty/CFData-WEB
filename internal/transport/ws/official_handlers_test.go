package ws

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/model"
	"github.com/PoemMisty/CFData-WEB/internal/netx"
	"github.com/PoemMisty/CFData-WEB/internal/scan"
	"github.com/PoemMisty/CFData-WEB/internal/speed"
	"github.com/PoemMisty/CFData-WEB/internal/task"
)

// officialTestEnv 聚合官方处理器测试所需的实例与捕获器。
type officialTestEnv struct {
	// handlers 是被测官方处理器。
	handlers *officialHandlers
	// store 是配置存储。
	store *config.Store
	// broadcaster 捕获全部广播。
	broadcaster *recordingBroadcaster
	// logs 是系统日志总线。
	logs *LogHub
}

// newOfficialTestEnv 构造默认配置、记录型广播器与官方处理器，并替换网络依赖。
func newOfficialTestEnv(t *testing.T) *officialTestEnv {
	t.Helper()
	cleanupResultBase(t, config.Default().Output.Export.File)
	b := newRecordingBroadcaster(256)
	logs := NewLogHub(b, nil)
	store := config.NewStore(filepath.Join(t.TempDir(), "cfdata-config.json"), config.Default())
	ctrl := NewTaskController(nil, b, logs, nil)
	h := newOfficialHandlers(ctrl, store, nil, logs, nil)
	h.sourceFor = func(int) scan.Source { return scan.BytesSource(nil) }
	h.loadLocations = func(context.Context, func(string, ...any)) scan.LocationLookup { return nil }
	h.dialerFor = func(config.File) *netx.Dialer { return netx.NewDialer(0, nil) }
	return &officialTestEnv{handlers: h, store: store, broadcaster: b, logs: logs}
}

// decodeLogEnvelope 解析 system/log 负载。
func decodeLogEnvelope(t *testing.T, env Envelope) LogEntry {
	t.Helper()
	if env.Type != TypeSystemLog {
		t.Fatalf("信封类型 = %q，期望 %q", env.Type, TypeSystemLog)
	}
	var entry LogEntry
	if err := json.Unmarshal(env.Data, &entry); err != nil {
		t.Fatalf("解析 system/log 失败: %v", err)
	}
	return entry
}

// readEnvelopesUntil 读取下行直到集齐 want 中的类型（默认 5s 超时）。
func readEnvelopesUntil(t *testing.T, conn *websocket.Conn, want ...string) map[string]Envelope {
	t.Helper()
	return readEnvelopesUntilTimeout(t, conn, 5*time.Second, want...)
}

// readEnvelopesUntilTimeout 与 readEnvelopesUntil 行为一致，但使用自定义读取超时。
//
// 供 -race 高负载下大帧解码较慢的用例放宽等待，降低 CPU 争抢导致的偶发超时；
// 不改变“必须收到目标类型”的断言语义。
func readEnvelopesUntilTimeout(t *testing.T, conn *websocket.Conn, timeout time.Duration, want ...string) map[string]Envelope {
	t.Helper()
	need := make(map[string]struct{}, len(want))
	for _, typ := range want {
		need[typ] = struct{}{}
	}
	got := make(map[string]Envelope, len(need))
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	for len(got) < len(need) {
		_, data, err := conn.Read(ctx)
		if err != nil {
			t.Fatalf("等待下行超时：已收到=%v 缺失=%v 错误=%v", keysOf(got), missingOf(need, got), err)
		}
		env, err := ParseEnvelope(data)
		if err != nil {
			t.Fatalf("解析下行信封失败: %v (%s)", err, data)
		}
		if _, ok := need[env.Type]; ok {
			got[env.Type] = env
		}
	}
	return got
}

// keysOf 返回已收集信封的类型键。
func keysOf(m map[string]Envelope) []string {
	out := make([]string, 0, len(m))
	for key := range m {
		out = append(out, key)
	}
	return out
}

// missingOf 返回尚未收集的期望类型。
func missingOf(need map[string]struct{}, got map[string]Envelope) []string {
	out := make([]string, 0, len(need))
	for key := range need {
		if _, ok := got[key]; !ok {
			out = append(out, key)
		}
	}
	return out
}

// fakeOfficialRunner 是可控的 RunOfficial 替身。
type fakeOfficialRunner struct {
	// mu 保护全部字段。
	mu sync.Mutex
	// opts 是最近一次调用参数。
	opts scan.OfficialOptions
	// results 是返回的命中结果。
	results []model.ScanResult
	// progress 是依次触发的进度。
	progress [][2]int
	// failures 是触发的失败次数。
	failures int
	// err 是返回错误。
	err error
}

// run 触发注入回调并返回预设结果。
func (f *fakeOfficialRunner) run(_ context.Context, opts scan.OfficialOptions) ([]model.ScanResult, []model.DataCenterInfo, error) {
	f.mu.Lock()
	f.opts = opts
	progress, failures, results, err := f.progress, f.failures, f.results, f.err
	f.mu.Unlock()
	for _, item := range progress {
		if opts.OnProgress != nil {
			opts.OnProgress(item[0], item[1])
		}
	}
	for i := 0; i < failures; i++ {
		if opts.OnFailure != nil {
			opts.OnFailure("failed-ip", "reason", "detail")
		}
	}
	for _, res := range results {
		if opts.OnResult != nil {
			opts.OnResult(res)
		}
	}
	return results, nil, err
}

// options 返回最近一次调用参数。
func (f *fakeOfficialRunner) options() scan.OfficialOptions {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.opts
}

// TestOfficialStartWSFlow 通过真实 WS 握手验证 progress/result/complete 双事件与 DTO。
func TestOfficialStartWSFlow(t *testing.T) {
	env := newOfficialTestEnv(t)
	runner := &fakeOfficialRunner{
		results:  []model.ScanResult{{IP: "1.1.1.1", Port: 8443, DataCenter: "HKG", DCCountry: "HK", Region: "Asia", City: "Hong Kong", LatencyStr: "10ms"}},
		progress: [][2]int{{1, 2}, {2, 2}},
		failures: 1,
	}
	env.handlers.runOfficial = runner.run
	reg := NewRegistry()
	if err := env.handlers.register(reg); err != nil {
		t.Fatalf("注册 official 处理器失败: %v", err)
	}
	ts, server := startServer(t, Options{Registry: reg})
	// 任务事件必须经真实 Server 广播给 WS 客户端；测试环境的记录型广播器只用于
	// 直接调用处理器的用例。
	env.handlers.ctrl.broadcaster = server
	conn := dialWS(t, ts)

	payload := `{"v":2,"type":"official/start","data":{"config":{"scan":{"mode":"httping"},"official":{"ipType":6,"threads":3,"port":8443,"delay":25,"dc":"HKG"}}}}`
	writeRaw(t, conn, payload)
	envs := readEnvelopesUntil(t, conn, TypeTaskSnapshot, TypeOfficialProgress, TypeOfficialResult, TypeOfficialComplete, TypeTaskEnded, TypeNSBCSVHeader, TypeNSBCSVComplete)

	var csv model.CSVCompletePayload
	if err := json.Unmarshal(envs[TypeNSBCSVComplete].Data, &csv); err != nil {
		t.Fatalf("解析 nsb/csv_complete 失败: %v", err)
	}
	if csv.Status != "success" || csv.Message != officialScanSavedMessage ||
		!strings.HasSuffix(csv.File, "-scan.csv") || len(csv.Headers) == 0 || len(csv.Rows) != 1 {
		t.Fatalf("官方扫描 CSV 事件异常: %+v", csv)
	}
	var csvHeader model.CSVHeaderPayload
	if err := json.Unmarshal(envs[TypeNSBCSVHeader].Data, &csvHeader); err != nil {
		t.Fatalf("解析 nsb/csv_header 失败: %v", err)
	}
	if csvHeader.File != csv.File || len(csvHeader.Rows) != 0 || len(csvHeader.Headers) != len(csv.Headers) {
		t.Fatalf("CSV 表头事件异常: %+v", csvHeader)
	}

	var scanPayload scanResultPayload
	if err := json.Unmarshal(envs[TypeOfficialResult].Data, &scanPayload); err != nil {
		t.Fatalf("解析 official/result 失败: %v", err)
	}
	if scanPayload.Result.IP != "1.1.1.1" || scanPayload.Result.Port != 8443 ||
		scanPayload.Result.DC != "HKG" || scanPayload.Result.DCCountry != "HK" ||
		scanPayload.Result.City != "Hong Kong" || scanPayload.Result.LatencyStr != "10ms" {
		t.Fatalf("扫描结果 DTO 异常: %+v", scanPayload.Result)
	}

	var complete taskEndedPayload
	if err := json.Unmarshal(envs[TypeOfficialComplete].Data, &complete); err != nil {
		t.Fatalf("解析 official/complete 失败: %v", err)
	}
	if complete.Outcome != task.OutcomeComplete.String() || complete.Snapshot.Phase != "扫描完成" {
		t.Fatalf("完成事件异常: %+v", complete)
	}
	if complete.Snapshot.DCCount != 1 || complete.Snapshot.DCInfo != "HKG(Hong Kong)" {
		t.Fatalf("DC 摘要异常: dcCount=%d dcInfo=%q", complete.Snapshot.DCCount, complete.Snapshot.DCInfo)
	}
	if complete.Snapshot.ScanTotal != 2 || complete.Snapshot.ScanSuccess != 1 || complete.Snapshot.ScanFailed != 1 {
		t.Fatalf("扫描计数异常: %+v", complete.Snapshot)
	}

	opts := runner.options()
	if opts.IPType != 6 || opts.Threads != 3 || opts.Port != 8443 || opts.ScanMode != model.ScanModeHTTPing {
		t.Fatalf("任务参数未应用 config 覆盖: %+v", opts)
	}
	if opts.Delay != 25*time.Millisecond {
		t.Fatalf("Delay = %v，期望 25ms", opts.Delay)
	}
	if got := env.store.Get().Official.Port; got != config.Default().Official.Port {
		t.Fatalf("config 覆盖不应写回 Store，port=%d", got)
	}
	if last := env.handlers.state.last(); len(last) != 1 || last[0].IP != "1.1.1.1" {
		t.Fatalf("最近扫描结果未保存: %+v", last)
	}
	waitManagerIdle(t, env.handlers.ctrl.manager)
}

// TestOfficialStartBusyKeepsCurrent 验证 busy 时只写 warn 日志且不破坏当前任务。
func TestOfficialStartBusyKeepsCurrent(t *testing.T) {
	env := newOfficialTestEnv(t)
	release := make(chan struct{})
	if !env.handlers.ctrl.Start(context.Background(), "当前任务", "nsb", nil, func(context.Context, *task.Session) {
		<-release
	}) {
		t.Fatal("预置任务 Start 应成功")
	}
	if err := env.handlers.handleStart(Envelope{}); err != nil {
		t.Fatalf("busy 时 handleStart 不应返回错误: %v", err)
	}
	entry := decodeLogEnvelope(t, env.broadcaster.waitType(t, TypeSystemLog))
	if entry.Level != LogLevelWarn || entry.Scope != "official" || entry.Message != officialBusyMessage {
		t.Fatalf("busy 日志异常: %+v", entry)
	}
	snapshot, ok := env.handlers.ctrl.Snapshot()
	if !ok || snapshot.Label != "当前任务" {
		t.Fatalf("busy 不应替换当前任务: ok=%t snapshot=%+v", ok, snapshot)
	}
	close(release)
	waitManagerIdle(t, env.handlers.ctrl.manager)
}

// TestOfficialStartInvalidPayloadOnlyLogs 验证坏负载只日志、不启动任务。
func TestOfficialStartInvalidPayloadOnlyLogs(t *testing.T) {
	env := newOfficialTestEnv(t)
	logf, logCh := newLogSink(4)
	env.handlers.logf = logf
	if err := env.handlers.handleStart(Envelope{ID: "bad", Data: json.RawMessage("{bad")}); err != nil {
		t.Fatalf("坏负载不应返回错误: %v", err)
	}
	if env.handlers.ctrl.AnyRunning() {
		t.Fatal("坏负载不应启动任务")
	}
	if env.broadcaster.count() != 0 {
		t.Fatalf("坏负载不应广播，实际 %d 条", env.broadcaster.count())
	}
	select {
	case line := <-logCh:
		if !strings.Contains(line, TypeOfficialStart) {
			t.Fatalf("日志缺少消息类型: %q", line)
		}
	case <-time.After(testWaitTimeout):
		t.Fatal("未收到解析失败日志")
	}
}

// TestOfficialStartValidationFailureLogs 验证校验失败写 error 日志且不启动任务。
func TestOfficialStartValidationFailureLogs(t *testing.T) {
	env := newOfficialTestEnv(t)
	if err := env.handlers.handleStart(Envelope{Data: json.RawMessage(`{"config":{"official":{"port":0}}}`)}); err != nil {
		t.Fatalf("校验失败不应返回错误: %v", err)
	}
	entry := decodeLogEnvelope(t, env.broadcaster.waitType(t, TypeSystemLog))
	if entry.Level != LogLevelError || entry.Message != officialValidateMessage {
		t.Fatalf("校验失败日志异常: %+v", entry)
	}
	if env.handlers.ctrl.AnyRunning() {
		t.Fatal("校验失败不应启动任务")
	}
}

// TestOfficialTestExplicitIPsBackfill 验证显式 ips 回填最近结果、去重保序与 config 覆盖。
func TestOfficialTestExplicitIPsBackfill(t *testing.T) {
	env := newOfficialTestEnv(t)
	env.handlers.state.set([]model.ScanResult{{
		IP: "1.1.1.1", Port: 2053, DataCenter: "HKG", DCCountry: "HK", Region: "Asia", City: "Hong Kong",
	}})
	type call struct {
		opts scan.DetailedOptions
	}
	called := make(chan call, 1)
	env.handlers.runDetailed = func(_ context.Context, opts scan.DetailedOptions) ([]model.TestResult, error) {
		called <- call{opts: opts}
		return []model.TestResult{}, nil
	}
	payload := `{"ips":[" 1.1.1.1 ","3.3.3.3","1.1.1.1",""],"config":{"official":{"port":8443,"dc":"HKG"}}}`
	if err := env.handlers.handleTest(Envelope{Data: json.RawMessage(payload)}); err != nil {
		t.Fatalf("handleTest 不应返回错误: %v", err)
	}
	var got call
	select {
	case got = <-called:
	case <-time.After(testWaitTimeout):
		t.Fatal("未调用 runDetailed")
	}
	if len(got.opts.Candidates) != 2 {
		t.Fatalf("候选数 = %d，期望去重后 2", len(got.opts.Candidates))
	}
	if got.opts.Candidates[0].IP != "1.1.1.1" || got.opts.Candidates[0].Port != 2053 || got.opts.Candidates[0].DataCenter != "HKG" {
		t.Fatalf("匹配候选未回填: %+v", got.opts.Candidates[0])
	}
	if got.opts.Candidates[1].IP != "3.3.3.3" || got.opts.Candidates[1].Port != 8443 || got.opts.Candidates[1].DataCenter != "" {
		t.Fatalf("未匹配候选应回退配置端口: %+v", got.opts.Candidates[1])
	}
	if got.opts.DC != "HKG" || got.opts.Port != 8443 {
		t.Fatalf("DC/端口覆盖未生效: %+v", got.opts)
	}
	if env.store.Get().Official.Port != config.Default().Official.Port {
		t.Fatalf("config 覆盖不应写回 Store，port=%d", env.store.Get().Official.Port)
	}
	waitManagerIdle(t, env.handlers.ctrl.manager)
}

// TestOfficialTestRequestCandidatesBackfill 验证实例状态为空（后端重启/恢复上次结果）
// 时，请求携带的 candidates 仍能为详细测试回填 DC/国家/地区/城市/端口。
func TestOfficialTestRequestCandidatesBackfill(t *testing.T) {
	env := newOfficialTestEnv(t)
	got := make(chan []model.ScanResult, 1)
	env.handlers.runDetailed = func(_ context.Context, opts scan.DetailedOptions) ([]model.TestResult, error) {
		got <- opts.Candidates
		return []model.TestResult{}, nil
	}
	payload := `{"ips":["1.1.1.1"],"candidates":[{"ip":"1.1.1.1","port":2053,"dc":"HKG","dcCountry":"HK","region":"Asia","city":"Hong Kong","latencyStr":"12ms"}]}`
	if err := env.handlers.handleTest(Envelope{Data: json.RawMessage(payload)}); err != nil {
		t.Fatalf("handleTest 不应返回错误: %v", err)
	}
	select {
	case candidates := <-got:
		if len(candidates) != 1 {
			t.Fatalf("候选数 = %d，期望 1", len(candidates))
		}
		cand := candidates[0]
		if cand.IP != "1.1.1.1" || cand.Port != 2053 || cand.DataCenter != "HKG" ||
			cand.DCCountry != "HK" || cand.Region != "Asia" || cand.City != "Hong Kong" {
			t.Fatalf("请求元数据未回填: %+v", cand)
		}
	case <-time.After(testWaitTimeout):
		t.Fatal("未调用 runDetailed")
	}
	waitManagerIdle(t, env.handlers.ctrl.manager)
}

// TestOfficialTestRequestCandidatesOverrideState 验证请求元数据覆盖实例状态中同 IP
// 的旧扫描行（请求对应用户当前看到的结果）。
func TestOfficialTestRequestCandidatesOverrideState(t *testing.T) {
	env := newOfficialTestEnv(t)
	env.handlers.state.set([]model.ScanResult{{
		IP: "1.1.1.1", Port: 443, DataCenter: "SJC", DCCountry: "US", Region: "CA", City: "San Jose",
	}})
	got := make(chan []model.ScanResult, 1)
	env.handlers.runDetailed = func(_ context.Context, opts scan.DetailedOptions) ([]model.TestResult, error) {
		got <- opts.Candidates
		return []model.TestResult{}, nil
	}
	payload := `{"ips":["1.1.1.1"],"candidates":[{"ip":"1.1.1.1","port":8443,"dc":"HKG","dcCountry":"HK","region":"Asia","city":"Hong Kong","latencyStr":"9ms"}]}`
	if err := env.handlers.handleTest(Envelope{Data: json.RawMessage(payload)}); err != nil {
		t.Fatalf("handleTest 不应返回错误: %v", err)
	}
	select {
	case candidates := <-got:
		if len(candidates) != 1 {
			t.Fatalf("候选数 = %d，期望 1", len(candidates))
		}
		cand := candidates[0]
		if cand.Port != 8443 || cand.DataCenter != "HKG" || cand.DCCountry != "HK" ||
			cand.Region != "Asia" || cand.City != "Hong Kong" {
			t.Fatalf("请求元数据未覆盖旧状态: %+v", cand)
		}
	case <-time.After(testWaitTimeout):
		t.Fatal("未调用 runDetailed")
	}
	waitManagerIdle(t, env.handlers.ctrl.manager)
}

// TestOfficialTestNilIPsIgnoresCandidates 验证 ips==nil 时仍只使用实例最近扫描结果，
// 请求 candidates 不参与（保持“使用最近扫描”语义）。
func TestOfficialTestNilIPsIgnoresCandidates(t *testing.T) {
	env := newOfficialTestEnv(t)
	env.handlers.state.set([]model.ScanResult{{
		IP: "1.1.1.1", Port: 443, DataCenter: "SJC", DCCountry: "US", Region: "CA", City: "San Jose",
	}})
	got := make(chan []model.ScanResult, 1)
	env.handlers.runDetailed = func(_ context.Context, opts scan.DetailedOptions) ([]model.TestResult, error) {
		got <- opts.Candidates
		return []model.TestResult{}, nil
	}
	payload := `{"candidates":[{"ip":"1.1.1.1","port":8443,"dc":"HKG","dcCountry":"HK","region":"Asia","city":"Hong Kong"}]}`
	if err := env.handlers.handleTest(Envelope{Data: json.RawMessage(payload)}); err != nil {
		t.Fatalf("handleTest 不应返回错误: %v", err)
	}
	select {
	case candidates := <-got:
		if len(candidates) != 1 {
			t.Fatalf("候选数 = %d，期望 1", len(candidates))
		}
		cand := candidates[0]
		if cand.DataCenter != "SJC" || cand.Port != 443 || cand.City != "San Jose" {
			t.Fatalf("ips==nil 应忽略请求 candidates 并使用最近扫描: %+v", cand)
		}
	case <-time.After(testWaitTimeout):
		t.Fatal("未调用 runDetailed")
	}
	waitManagerIdle(t, env.handlers.ctrl.manager)
}

// TestMergeCandidateMeta 覆盖跨来源合并：last 首现顺序 + 追加 requested 新 IP，
// 同 IP 由 requested 覆盖，空 IP 跳过。
func TestMergeCandidateMeta(t *testing.T) {
	last := []model.ScanResult{
		{IP: "1.1.1.1", Port: 443, DataCenter: "SJC", City: "San Jose"},
		{IP: "2.2.2.2", Port: 443, DataCenter: "LAX", City: "Los Angeles"},
	}
	requested := []scanResultDTO{
		{IP: " 1.1.1.1 ", Port: 8443, DC: "HKG", DCCountry: "HK", Region: "Asia", City: "Hong Kong"},
		{IP: "3.3.3.3", Port: 2053, DC: "NRT", City: "Tokyo"},
		{IP: "   ", Port: 1, DC: "BAD"},
	}
	got := mergeCandidateMeta(last, requested)
	if len(got) != 3 {
		t.Fatalf("合并结果数 = %d，期望 3: %+v", len(got), got)
	}
	if got[0].IP != "1.1.1.1" || got[1].IP != "2.2.2.2" || got[2].IP != "3.3.3.3" {
		t.Fatalf("合并顺序异常（应为 last 首现 + 追加新 IP）: %+v", got)
	}
	if got[0].Port != 8443 || got[0].DataCenter != "HKG" || got[0].City != "Hong Kong" {
		t.Fatalf("同 IP 请求元数据未覆盖 last: %+v", got[0])
	}
	if got[1].DataCenter != "LAX" || got[1].City != "Los Angeles" {
		t.Fatalf("未请求覆盖的 last 元数据不应变化: %+v", got[1])
	}
	if got[2].DataCenter != "NRT" || got[2].Port != 2053 {
		t.Fatalf("新增 IP 元数据异常: %+v", got[2])
	}
}

// TestOfficialTestUsesLastScan 验证缺省 ips 使用最近一次成功扫描结果。
func TestOfficialTestUsesLastScan(t *testing.T) {
	env := newOfficialTestEnv(t)
	last := []model.ScanResult{{IP: "1.1.1.1", Port: 443, DataCenter: "SJC"}, {IP: "2.2.2.2", Port: 443, DataCenter: "LAX"}}
	env.handlers.state.set(last)
	got := make(chan []model.ScanResult, 1)
	env.handlers.runDetailed = func(_ context.Context, opts scan.DetailedOptions) ([]model.TestResult, error) {
		got <- opts.Candidates
		return []model.TestResult{}, nil
	}
	if err := env.handlers.handleTest(Envelope{}); err != nil {
		t.Fatalf("handleTest 不应返回错误: %v", err)
	}
	select {
	case candidates := <-got:
		if len(candidates) != 2 || candidates[0].IP != "1.1.1.1" || candidates[1].IP != "2.2.2.2" {
			t.Fatalf("未使用 lastScan: %+v", candidates)
		}
	case <-time.After(testWaitTimeout):
		t.Fatal("未调用 runDetailed")
	}
	waitManagerIdle(t, env.handlers.ctrl.manager)
}

// TestOfficialTestNoLastScanNoTask 验证缺省 ips 且无 lastScan 时只记日志不启动。
func TestOfficialTestNoLastScanNoTask(t *testing.T) {
	env := newOfficialTestEnv(t)
	called := false
	env.handlers.runDetailed = func(_ context.Context, _ scan.DetailedOptions) ([]model.TestResult, error) {
		called = true
		return nil, nil
	}
	if err := env.handlers.handleTest(Envelope{}); err != nil {
		t.Fatalf("handleTest 不应返回错误: %v", err)
	}
	entry := decodeLogEnvelope(t, env.broadcaster.waitType(t, TypeSystemLog))
	if entry.Level != LogLevelWarn || entry.Message != officialNoScanMessage {
		t.Fatalf("缺少 lastScan 日志异常: %+v", entry)
	}
	if called || env.handlers.ctrl.AnyRunning() {
		t.Fatal("无 lastScan 不应启动任务")
	}
}

// TestOfficialTestDetailedFlow 验证详细测试进度/结果 DTO 与 complete 双事件。
func TestOfficialTestDetailedFlow(t *testing.T) {
	env := newOfficialTestEnv(t)
	env.handlers.state.set([]model.ScanResult{{IP: "1.1.1.1", Port: 2053, DataCenter: "HKG", City: "Hong Kong"}})
	result := model.TestResult{
		IP: "1.1.1.1", Port: 2053, DataCenter: "HKG", DCCountry: "HK", Region: "Asia", City: "Hong Kong",
		MinLatency: 11 * time.Millisecond, MaxLatency: 30 * time.Millisecond, AvgLatency: 12900 * time.Microsecond,
		LossRate: 0.25, Speed: "1.20MB/s",
	}
	env.handlers.runDetailed = func(_ context.Context, opts scan.DetailedOptions) ([]model.TestResult, error) {
		if opts.OnProgress != nil {
			// 大规模首个进度按步长降频，覆盖 OnProgress 的跳过分支。
			opts.OnProgress(1, 1000)
		}
		if opts.OnProgress != nil {
			opts.OnProgress(1, 2)
		}
		if opts.OnFailure != nil {
			opts.OnFailure("x", "reason", "detail")
		}
		if opts.OnResult != nil {
			opts.OnResult(result)
		}
		if opts.OnProgress != nil {
			opts.OnProgress(2, 2)
		}
		return []model.TestResult{result}, nil
	}
	if err := env.handlers.handleTest(Envelope{Data: json.RawMessage(`{"ips":["1.1.1.1"]}`)}); err != nil {
		t.Fatalf("handleTest 不应返回错误: %v", err)
	}
	envs := env.broadcaster.waitTypes(t, TypeOfficialTestResult, TypeOfficialProgress, TypeOfficialComplete, TypeTaskEnded, TypeNSBCSVHeader, TypeNSBCSVComplete)
	assertOfficialTestDetailedFlowResult(t, env, envs)
	waitManagerIdle(t, env.handlers.ctrl.manager)
}

// assertOfficialTestDetailedFlowResult 校验官方详细测试的 CSV 双事件与顺序、
// 测试结果 DTO 字段/延迟格式/lossRate/speed 原样以及完成快照计数。
func assertOfficialTestDetailedFlowResult(
	t *testing.T,
	env *officialTestEnv,
	envs map[string]Envelope,
) {
	t.Helper()
	var csvComplete model.CSVCompletePayload
	if err := json.Unmarshal(envs[TypeNSBCSVComplete].Data, &csvComplete); err != nil {
		t.Fatalf("解析 nsb/csv_complete 失败: %v", err)
	}
	if csvComplete.Status != "success" || csvComplete.Message != officialTestSavedMessage ||
		!strings.HasSuffix(csvComplete.File, "-test.csv") || len(csvComplete.Rows) != 1 {
		t.Fatalf("官方详细测试 CSV 事件异常: %+v", csvComplete)
	}
	var csvHeader model.CSVHeaderPayload
	if err := json.Unmarshal(envs[TypeNSBCSVHeader].Data, &csvHeader); err != nil {
		t.Fatalf("解析 nsb/csv_header 失败: %v", err)
	}
	if csvHeader.File != csvComplete.File || len(csvHeader.Headers) != len(csvComplete.Headers) {
		t.Fatalf("CSV 表头事件异常: %+v", csvHeader)
	}
	// CSV 事件必须先于 task/ended（用记录顺序断言，而非顺序无关的 waitTypes）。
	types := envelopeTypesSnapshot(env.broadcaster)
	csvIdx, endedIdx := -1, -1
	for i, typ := range types {
		switch typ {
		case TypeNSBCSVComplete:
			csvIdx = i
		case TypeTaskEnded:
			endedIdx = i
		}
	}
	if csvIdx < 0 || endedIdx < 0 || csvIdx > endedIdx {
		t.Fatalf("CSV 事件应先于 task/ended: csv=%d ended=%d types=%v", csvIdx, endedIdx, types)
	}

	var testPayload testResultPayload
	if err := json.Unmarshal(envs[TypeOfficialTestResult].Data, &testPayload); err != nil {
		t.Fatalf("解析 official/test_result 失败: %v", err)
	}
	got := testPayload.Result
	if got.IP != "1.1.1.1" || got.Port != 2053 || got.DC != "HKG" || got.City != "Hong Kong" {
		t.Fatalf("测试结果字段异常: %+v", got)
	}
	if got.MinLatency != "11ms" || got.MaxLatency != "30ms" || got.AvgLatency != "12ms" {
		t.Fatalf("延迟格式异常: %+v", got)
	}
	if got.LossRate != 0.25 || got.Speed != "1.20MB/s" {
		t.Fatalf("lossRate/speed 应原样: %+v", got)
	}

	var complete taskEndedPayload
	if err := json.Unmarshal(envs[TypeOfficialComplete].Data, &complete); err != nil {
		t.Fatalf("解析 official/complete 失败: %v", err)
	}
	if complete.Snapshot.Phase != "详细测试完成" || complete.Snapshot.TestCount != 1 ||
		complete.Snapshot.ScanFailed != 1 || complete.Snapshot.ScanSuccess != 1 ||
		complete.Snapshot.ScanTotal != 2 {
		t.Fatalf("详细测试完成快照异常: %+v", complete.Snapshot)
	}
}

// TestOfficialTestZeroResultsKeepsCSV 验证详细测试零结果时保留上一份 CSV 且不广播。
func TestOfficialTestZeroResultsKeepsCSV(t *testing.T) {
	env := newOfficialTestEnv(t)
	cfg := env.store.Get()
	baseline := env.handlers.ctrl.results.setOfficialTests(
		[]model.TestResult{{IP: "1.1.1.1", Port: 443}}, model.ScanModeTCPing, cfg)
	if baseline.path == "" {
		t.Fatalf("预置官方 CSV 失败: %+v", baseline)
	}
	env.handlers.state.set([]model.ScanResult{{IP: "1.1.1.1", Port: 443}})
	env.handlers.runDetailed = func(context.Context, scan.DetailedOptions) ([]model.TestResult, error) {
		return nil, nil
	}
	if err := env.handlers.handleTest(Envelope{Data: json.RawMessage(`{"ips":["1.1.1.1"]}`)}); err != nil {
		t.Fatalf("handleTest 不应返回错误: %v", err)
	}
	env.broadcaster.waitTypes(t, TypeOfficialComplete, TypeTaskEnded)
	after, ok := env.handlers.ctrl.results.latestArtifact()
	if !ok || after.path != baseline.path || after.message != baseline.message {
		t.Fatalf("零结果不应改写 CSV: before=%+v after=%+v", baseline, after)
	}
	for _, typ := range envelopeTypesSnapshot(env.broadcaster) {
		if typ == TypeNSBCSVHeader || typ == TypeNSBCSVComplete {
			t.Fatalf("零结果不应广播 CSV 事件，实际 %s", typ)
		}
	}
	// R3：零结果应清空官方测试记忆，后续官方测速不得合并上一轮陈旧测试后重写 CSV。
	if artifact, ok := env.handlers.ctrl.results.mergeOfficialSpeed([]speed.Measurement{{
		IP: "1.1.1.1", Port: 443, Tested: true, MBps: 10, Text: "10.00MB/s", Qualified: true,
	}}, cfg); ok || artifact.path != "" {
		t.Fatalf("零结果后官方测速不应重写 CSV: ok=%t %+v", ok, artifact)
	}
	final, ok := env.handlers.ctrl.results.latestArtifact()
	if !ok || final.path != baseline.path {
		t.Fatalf("零结果后测速不应改写磁盘 artifact: before=%+v after=%+v", baseline, final)
	}
	waitManagerIdle(t, env.handlers.ctrl.manager)
}

// envelopeTypesSnapshot 返回捕获器已记录信封类型的有序副本，用于断言广播先后。
func envelopeTypesSnapshot(b *recordingBroadcaster) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]string, len(b.envs))
	for i, env := range b.envs {
		out[i] = env.Type
	}
	return out
}

// TestOfficialTestLabelContract 钉住官方详细测试任务标签字面量。
//
// 前端 `web/src/composables/useOfficialRows.ts` 的 `OFFICIAL_TEST_LABEL` 依赖该
// 字面量判定“测试结束自动收起”；后端若改名会让前端行为静默失效，故用测试锁定契约。
func TestOfficialTestLabelContract(t *testing.T) {
	if officialTestLabel != "官方详细测试" {
		t.Fatalf("officialTestLabel = %q，期望 %q（前端 OFFICIAL_TEST_LABEL 依赖该字面量）",
			officialTestLabel, "官方详细测试")
	}
}

// TestShouldReportProgress 覆盖降频规则：小规模逐条、大规模按步长、完成必报。
func TestShouldReportProgress(t *testing.T) {
	cases := []struct {
		// done 是已完成数量。
		done int
		// total 是总量。
		total int
		// want 是期望是否上报。
		want bool
	}{
		{done: 0, total: 0, want: true},
		{done: 0, total: 10, want: true},
		{done: -1, total: 10, want: true},
		{done: 1, total: 2, want: true},
		{done: 2, total: 2, want: true},
		{done: 1, total: 1000, want: false},
		{done: 9, total: 1000, want: false},
		{done: 10, total: 1000, want: true},
		{done: 500, total: 1000, want: true},
		{done: 1001, total: 1000, want: true},
	}
	for _, tc := range cases {
		if got := shouldReportProgress(tc.done, tc.total); got != tc.want {
			t.Fatalf("shouldReportProgress(%d,%d) = %t，期望 %t", tc.done, tc.total, got, tc.want)
		}
	}
}

// TestUpdateDetailedProgressCountsConsistent 验证详细测试进度与结束快照的计数语义
// 完全一致（ScanTotal/ScanSuccess/ScanFailed/TestCount）。
func TestUpdateDetailedProgressCountsConsistent(t *testing.T) {
	session := task.NewSession(nil, nil)
	stats := &officialScanStats{}
	stats.setProgress(1, 2)
	stats.addResult()
	stats.addFailure()

	updateDetailedProgress(session, stats.counts(), 1, 2)
	snap := session.Snapshot()
	if snap.ScanTotal != 2 || snap.ScanSuccess != 1 || snap.ScanFailed != 1 || snap.TestCount != 1 {
		t.Fatalf("详细测试进度计数异常: %+v", snap)
	}

	finalizeDetailed(session, []model.TestResult{{IP: "1.1.1.1"}}, stats.counts())
	final := session.Snapshot()
	if final.ScanTotal != snap.ScanTotal || final.ScanSuccess != snap.ScanSuccess ||
		final.ScanFailed != snap.ScanFailed || final.TestCount != snap.TestCount {
		t.Fatalf("进度/结束计数不一致: progress=%+v final=%+v", snap, final)
	}
}

// TestOfficialProgressThrottled 验证大规模扫描时进度快照广播量显著低于逐条回调数。
func TestOfficialProgressThrottled(t *testing.T) {
	env := newOfficialTestEnv(t)
	const total = 1000
	progress := make([][2]int, 0, total)
	for i := 1; i <= total; i++ {
		progress = append(progress, [2]int{i, total})
	}
	env.handlers.runOfficial = (&fakeOfficialRunner{progress: progress}).run
	if err := env.handlers.handleStart(Envelope{}); err != nil {
		t.Fatalf("handleStart 不应返回错误: %v", err)
	}
	env.broadcaster.waitType(t, TypeOfficialComplete)

	count := 0
	for _, typ := range envelopeTypesSnapshot(env.broadcaster) {
		if typ == TypeOfficialProgress {
			count++
		}
	}
	// 1000 次回调按 total/100=10 降频约 100 次，加上准备/完成各一次；远低于 1000。
	if count < 90 || count > 110 {
		t.Fatalf("官方进度广播数 = %d，期望约 100（降频生效）", count)
	}
	waitManagerIdle(t, env.handlers.ctrl.manager)
}

// TestOfficialAsyncResultsBeforeComplete 验证异步结果广播无丢失且全部先于 complete。
func TestOfficialAsyncResultsBeforeComplete(t *testing.T) {
	env := newOfficialTestEnv(t)
	results := []model.ScanResult{
		{IP: "1.1.1.1", Port: 443},
		{IP: "2.2.2.2", Port: 443},
		{IP: "3.3.3.3", Port: 443},
	}
	env.handlers.runOfficial = (&fakeOfficialRunner{results: results, progress: [][2]int{{3, 3}}}).run
	if err := env.handlers.handleStart(Envelope{}); err != nil {
		t.Fatalf("handleStart 不应返回错误: %v", err)
	}
	env.broadcaster.waitTypes(t, TypeTaskEnded, TypeOfficialComplete)

	types := envelopeTypesSnapshot(env.broadcaster)
	resultCount, lastResult, ended, complete := 0, -1, -1, -1
	for i, typ := range types {
		switch typ {
		case TypeOfficialResult:
			resultCount++
			lastResult = i
		case TypeTaskEnded:
			ended = i
		case TypeOfficialComplete:
			complete = i
		}
	}
	if resultCount != len(results) {
		t.Fatalf("official/result 广播数 = %d，期望 %d（不得丢失）", resultCount, len(results))
	}
	if lastResult < 0 || ended < 0 || complete < 0 || lastResult > ended || ended > complete {
		t.Fatalf("广播顺序异常: lastResult=%d ended=%d complete=%d types=%v", lastResult, ended, complete, types)
	}
	waitManagerIdle(t, env.handlers.ctrl.manager)
}

// TestOfficialTestMissingMetaWarning 验证显式 ips+空 lastScan+DC 过滤时给出 warn 提示。
func TestOfficialTestMissingMetaWarning(t *testing.T) {
	env := newOfficialTestEnv(t)
	env.handlers.runDetailed = func(context.Context, scan.DetailedOptions) ([]model.TestResult, error) {
		return []model.TestResult{}, nil
	}
	payload := `{"ips":["1.1.1.1"],"config":{"official":{"dc":"HKG"}}}`
	if err := env.handlers.handleTest(Envelope{Data: json.RawMessage(payload)}); err != nil {
		t.Fatalf("handleTest 不应返回错误: %v", err)
	}
	entry := decodeLogEnvelope(t, env.broadcaster.waitType(t, TypeSystemLog))
	if entry.Level != LogLevelWarn || entry.Scope != "official" || entry.Message != officialMissingMetaMsg {
		t.Fatalf("缺少扫描元数据提示异常: %+v", entry)
	}
	waitManagerIdle(t, env.handlers.ctrl.manager)
}

// TestMergeOfficialConfig 覆盖局部配置合并的成功/失败与部分字段分支。
func TestMergeOfficialConfig(t *testing.T) {
	base := config.Default()
	if got, err := mergeOfficialConfig(base, nil); err != nil || got != base {
		t.Fatalf("缺失 config 应返回原值: err=%v got=%+v", err, got)
	}
	if got, err := mergeOfficialConfig(base, json.RawMessage("null")); err != nil || got != base {
		t.Fatalf("null config 应返回原值: err=%v", err)
	}
	if _, err := mergeOfficialConfig(base, json.RawMessage("{bad")); err == nil {
		t.Fatal("坏 JSON 应报错")
	}
	if _, err := mergeOfficialConfig(base, json.RawMessage(`[]`)); err == nil {
		t.Fatal("config 非对象应报错")
	}

	full := json.RawMessage(`{"scan":{"mode":"httping"},"official":{"ipType":6,"threads":7,"port":8443,"delay":25,"dc":"HKG","speed":{"url":"https://example","threads":2,"minMB":1.5,"limit":9}}}`)
	merged, err := mergeOfficialConfig(base, full)
	if err != nil {
		t.Fatalf("合并完整配置失败: %v", err)
	}
	if merged.Scan.Mode != model.ScanModeHTTPing || merged.Official.IPType != 6 || merged.Official.Threads != 7 ||
		merged.Official.Port != 8443 || merged.Official.Delay != 25 || merged.Official.DC != "HKG" {
		t.Fatalf("official 覆盖未生效: %+v", merged)
	}
	if merged.Official.Speed.URL != "https://example" || merged.Official.Speed.Threads != 2 ||
		merged.Official.Speed.MinMB != 1.5 || merged.Official.Speed.Limit != 9 {
		t.Fatalf("speed 覆盖未生效: %+v", merged.Official.Speed)
	}
	if merged.Output != base.Output || merged.Network != base.Network {
		t.Fatal("不应覆盖非官方字段")
	}

	partial := json.RawMessage(`{"scan":null,"official":null}`)
	if got, err := mergeOfficialConfig(base, partial); err != nil || got != base {
		t.Fatalf("空分节不应修改: err=%v", err)
	}
	onlyIP := json.RawMessage(`{"official":{"ipType":6}}`)
	got, err := mergeOfficialConfig(base, onlyIP)
	if err != nil {
		t.Fatalf("部分覆盖失败: %v", err)
	}
	if got.Official.IPType != 6 || got.Official.Threads != base.Official.Threads ||
		got.Official.Speed != base.Official.Speed {
		t.Fatalf("部分覆盖误改其它字段: %+v", got.Official)
	}
}

// TestDecodeOfficialPayload 覆盖缺失/null/合法/非法负载。
func TestDecodeOfficialPayload(t *testing.T) {
	for _, raw := range []string{"", "null"} {
		payload, err := decodeOfficialPayload(json.RawMessage(raw))
		if err != nil || payload.IPs != nil || len(payload.Config) != 0 {
			t.Fatalf("空负载解析异常: raw=%q err=%v payload=%+v", raw, err, payload)
		}
	}
	if _, err := decodeOfficialPayload(json.RawMessage("{bad")); err == nil {
		t.Fatal("坏 JSON 应报错")
	}
	if _, err := decodeOfficialPayload(json.RawMessage(`[]`)); err == nil {
		t.Fatal("非对象负载应报错")
	}
	payload, err := decodeOfficialPayload(json.RawMessage(`{"ips":["1.1.1.1"],"config":{"official":{"port":8443}}}`))
	if err != nil || payload.IPs == nil || len(*payload.IPs) != 1 || len(payload.Config) == 0 {
		t.Fatalf("合法负载解析异常: err=%v payload=%+v", err, payload)
	}
}

// TestOfficialDTOJSONFields 验证 DTO 的严格小写 JSON 字段与 avgLatency 格式。
func TestOfficialDTOJSONFields(t *testing.T) {
	scanRaw, err := json.Marshal(toScanResultDTO(model.ScanResult{
		IP: "1.1.1.1", Port: 443, DataCenter: "HKG", DCCountry: "HK", Region: "Asia", City: "Hong Kong", LatencyStr: "10ms",
	}))
	if err != nil {
		t.Fatalf("序列化扫描 DTO 失败: %v", err)
	}
	var scanMap map[string]any
	if err := json.Unmarshal(scanRaw, &scanMap); err != nil {
		t.Fatalf("反序列化扫描 DTO 失败: %v", err)
	}
	for _, key := range []string{"ip", "port", "dc", "dcCountry", "region", "city", "latencyStr"} {
		if _, ok := scanMap[key]; !ok {
			t.Fatalf("扫描 DTO 缺少字段 %q: %s", key, scanRaw)
		}
	}
	if _, ok := scanMap["DataCenter"]; ok {
		t.Fatalf("扫描 DTO 不应暴露 Go 字段名: %s", scanRaw)
	}

	testRaw, err := json.Marshal(toTestResultDTO(model.TestResult{
		IP: "1.1.1.1", Port: 443, DataCenter: "HKG", DCCountry: "HK", Region: "Asia", City: "Hong Kong",
		MinLatency: 11 * time.Millisecond, MaxLatency: 30 * time.Millisecond, AvgLatency: 12900 * time.Microsecond,
		LossRate: 0.25, Speed: "1.20MB/s",
	}))
	if err != nil {
		t.Fatalf("序列化测试 DTO 失败: %v", err)
	}
	var testMap map[string]any
	if err := json.Unmarshal(testRaw, &testMap); err != nil {
		t.Fatalf("反序列化测试 DTO 失败: %v", err)
	}
	if testMap["minLatency"] != "11ms" || testMap["maxLatency"] != "30ms" || testMap["avgLatency"] != "12ms" {
		t.Fatalf("延迟字段格式异常: %v", testMap)
	}
	if testMap["lossRate"] != 0.25 || testMap["speed"] != "1.20MB/s" {
		t.Fatalf("lossRate/speed 应原样: %v", testMap)
	}
	if _, ok := testMap["AvgLatency"]; ok {
		t.Fatalf("测试 DTO 不应暴露 Go 字段名: %s", testRaw)
	}
}

// TestRegisterOfficialHandlersValidation 验证 nil 参数与重复注册报错。
func TestRegisterOfficialHandlersValidation(t *testing.T) {
	env := newOfficialTestEnv(t)
	if err := RegisterOfficialHandlers(nil, env.handlers.ctrl, env.store, nil, env.logs, nil); err == nil {
		t.Fatal("nil 注册表应报错")
	}
	if err := RegisterOfficialHandlers(NewRegistry(), nil, env.store, nil, env.logs, nil); err == nil {
		t.Fatal("nil 控制器应报错")
	}
	if err := RegisterOfficialHandlers(NewRegistry(), env.handlers.ctrl, nil, nil, env.logs, nil); err == nil {
		t.Fatal("nil 存储应报错")
	}
	reg := NewRegistry()
	if err := RegisterOfficialHandlers(reg, env.handlers.ctrl, env.store, nil, env.logs, nil); err != nil {
		t.Fatalf("首次注册失败: %v", err)
	}
	if err := RegisterOfficialHandlers(reg, env.handlers.ctrl, env.store, nil, env.logs, nil); err == nil {
		t.Fatal("重复注册应报错")
	}
}

// TestOfficialHandlerConfigAndParseErrors 覆盖解析/合并/校验失败的无任务分支。
func TestOfficialHandlerConfigAndParseErrors(t *testing.T) {
	env := newOfficialTestEnv(t)
	logf, logCh := newLogSink(16)
	env.handlers.logf = logf
	cases := []struct {
		// name 是用例名。
		name string
		// run 是待执行处理器。
		run func() error
		// wantBroadcast 表示是否写 system/log（校验失败为 true）。
		wantBroadcast bool
	}{
		{name: "start 合并失败", run: func() error {
			return env.handlers.handleStart(Envelope{ID: "s", Data: json.RawMessage(`{"config":"bad"}`)})
		}},
		{name: "test 解析失败", run: func() error {
			return env.handlers.handleTest(Envelope{ID: "t", Data: json.RawMessage("{bad")})
		}},
		{name: "test 合并失败", run: func() error {
			return env.handlers.handleTest(Envelope{ID: "t", Data: json.RawMessage(`{"config":[]}`)})
		}},
		{name: "test 校验失败", run: func() error {
			return env.handlers.handleTest(Envelope{ID: "t", Data: json.RawMessage(`{"config":{"official":{"port":0}}}`)})
		}, wantBroadcast: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.run(); err != nil {
				t.Fatalf("处理器不应返回错误: %v", err)
			}
			if env.handlers.ctrl.AnyRunning() {
				t.Fatal("失败请求不应启动任务")
			}
			select {
			case line := <-logCh:
				if !strings.Contains(line, "official") {
					t.Fatalf("日志缺少命名空间: %q", line)
				}
			case <-time.After(testWaitTimeout):
				t.Fatal("失败请求应写服务端日志")
			}
			if tc.wantBroadcast {
				entry := decodeLogEnvelope(t, env.broadcaster.waitType(t, TypeSystemLog))
				if entry.Level != LogLevelError {
					t.Fatalf("校验失败应为 error 日志: %+v", entry)
				}
			}
		})
	}
}

// TestOfficialTestDispatchRegistered 通过注册表分发 official/test 覆盖注册闭包。
func TestOfficialTestDispatchRegistered(t *testing.T) {
	env := newOfficialTestEnv(t)
	env.handlers.runDetailed = func(context.Context, scan.DetailedOptions) ([]model.TestResult, error) {
		return []model.TestResult{}, nil
	}
	reg := NewRegistry()
	if err := env.handlers.register(reg); err != nil {
		t.Fatalf("注册失败: %v", err)
	}
	if err := reg.Dispatch(context.Background(), nil, Envelope{
		Type: TypeOfficialTest,
		Data: json.RawMessage(`{"ips":["1.1.1.1"]}`),
	}); err != nil {
		t.Fatalf("分发 official/test 失败: %v", err)
	}
	waitManagerIdle(t, env.handlers.ctrl.manager)
}

// TestOfficialTaskCanceled 覆盖扫描/测试任务体在取消后直接返回的分支。
func TestOfficialTaskCanceled(t *testing.T) {
	env := newOfficialTestEnv(t)
	called := 0
	env.handlers.runOfficial = func(context.Context, scan.OfficialOptions) ([]model.ScanResult, []model.DataCenterInfo, error) {
		called++
		return nil, nil, errors.New("boom")
	}
	env.handlers.runDetailed = func(context.Context, scan.DetailedOptions) ([]model.TestResult, error) {
		called++
		return nil, errors.New("boom")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	session := task.NewSession(nil, nil)
	env.handlers.runOfficialTask(ctx, session, config.Default())
	env.handlers.runDetailedTask(ctx, session, config.Default(), []model.ScanResult{{IP: "1.1.1.1"}})
	if called != 2 {
		t.Fatalf("run 调用次数 = %d，期望 2", called)
	}
}

// TestSummarizeDataCenters 覆盖空 DC、重复 DC 与无城市文本。
func TestSummarizeDataCenters(t *testing.T) {
	results := []model.ScanResult{
		{DataCenter: "HKG", City: "Hong Kong"},
		{DataCenter: "HKG", City: "ignored"},
		{DataCenter: ""},
		{DataCenter: "SJC"},
	}
	count, info := summarizeDataCenters(results)
	if count != 2 || info != "HKG(Hong Kong), SJC" {
		t.Fatalf("DC 摘要异常: count=%d info=%q", count, info)
	}
	if count, info := summarizeDataCenters(nil); count != 0 || info != "" {
		t.Fatalf("空结果摘要异常: count=%d info=%q", count, info)
	}
}

// TestOfficialScanFailure 覆盖 runOfficial 错误分支（固定日志/失败快照）。
func TestOfficialScanFailure(t *testing.T) {
	env := newOfficialTestEnv(t)
	env.handlers.runOfficial = func(context.Context, scan.OfficialOptions) ([]model.ScanResult, []model.DataCenterInfo, error) {
		return nil, nil, errors.New("boom")
	}
	if err := env.handlers.handleStart(Envelope{}); err != nil {
		t.Fatalf("handleStart 不应返回错误: %v", err)
	}
	envs := env.broadcaster.waitTypes(t, TypeSystemLog, TypeOfficialComplete)
	entry := decodeLogEnvelope(t, envs[TypeSystemLog])
	if entry.Level != LogLevelError || entry.Message != officialScanFailedMessage {
		t.Fatalf("扫描失败日志异常: %+v", entry)
	}
	var complete taskEndedPayload
	if err := json.Unmarshal(envs[TypeOfficialComplete].Data, &complete); err != nil {
		t.Fatalf("解析 official/complete 失败: %v", err)
	}
	if complete.Snapshot.Phase != "扫描失败" || complete.Snapshot.Message != officialScanFailedMessage {
		t.Fatalf("扫描失败快照异常: %+v", complete.Snapshot)
	}
	waitManagerIdle(t, env.handlers.ctrl.manager)
}

// TestOfficialDetailedFailure 覆盖 runDetailed 错误分支（固定日志/失败快照）。
func TestOfficialDetailedFailure(t *testing.T) {
	env := newOfficialTestEnv(t)
	env.handlers.runDetailed = func(context.Context, scan.DetailedOptions) ([]model.TestResult, error) {
		return nil, errors.New("boom")
	}
	if err := env.handlers.handleTest(Envelope{Data: json.RawMessage(`{"ips":["1.1.1.1"]}`)}); err != nil {
		t.Fatalf("handleTest 不应返回错误: %v", err)
	}
	envs := env.broadcaster.waitTypes(t, TypeSystemLog, TypeOfficialComplete)
	entry := decodeLogEnvelope(t, envs[TypeSystemLog])
	if entry.Level != LogLevelError || entry.Message != officialTestFailedMessage {
		t.Fatalf("详细测试失败日志异常: %+v", entry)
	}
	var complete taskEndedPayload
	if err := json.Unmarshal(envs[TypeOfficialComplete].Data, &complete); err != nil {
		t.Fatalf("解析 official/complete 失败: %v", err)
	}
	if complete.Snapshot.Phase != "详细测试失败" {
		t.Fatalf("详细测试失败快照异常: %+v", complete.Snapshot)
	}
	waitManagerIdle(t, env.handlers.ctrl.manager)
}

// TestOfficialBusyAndEmptyCandidates 覆盖详细测试 busy 与显式空 ips 分支。
func TestOfficialBusyAndEmptyCandidates(t *testing.T) {
	t.Run("test busy", func(t *testing.T) {
		env := newOfficialTestEnv(t)
		release := make(chan struct{})
		if !env.handlers.ctrl.Start(context.Background(), "当前", "nsb", nil, func(context.Context, *task.Session) {
			<-release
		}) {
			t.Fatal("预置任务 Start 应成功")
		}
		env.handlers.state.set([]model.ScanResult{{IP: "1.1.1.1", Port: 443}})
		if err := env.handlers.handleTest(Envelope{}); err != nil {
			t.Fatalf("busy handleTest 不应返回错误: %v", err)
		}
		entry := decodeLogEnvelope(t, env.broadcaster.waitType(t, TypeSystemLog))
		if entry.Level != LogLevelWarn || entry.Message != officialTestBusyMessage {
			t.Fatalf("test busy 日志异常: %+v", entry)
		}
		close(release)
		waitManagerIdle(t, env.handlers.ctrl.manager)
	})

	t.Run("显式空 ips", func(t *testing.T) {
		env := newOfficialTestEnv(t)
		if err := env.handlers.handleTest(Envelope{Data: json.RawMessage(`{"ips":[]}`)}); err != nil {
			t.Fatalf("空 ips 不应返回错误: %v", err)
		}
		entry := decodeLogEnvelope(t, env.broadcaster.waitType(t, TypeSystemLog))
		if entry.Message != officialNoCandidateMsg {
			t.Fatalf("空 ips 日志异常: %+v", entry)
		}
		if env.handlers.ctrl.AnyRunning() {
			t.Fatal("空 ips 不应启动任务")
		}
	})
}
