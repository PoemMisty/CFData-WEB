package ws

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/model"
	"github.com/PoemMisty/CFData-WEB/internal/netx"
	"github.com/PoemMisty/CFData-WEB/internal/reallink"
	"github.com/PoemMisty/CFData-WEB/internal/scan"
	"github.com/PoemMisty/CFData-WEB/internal/task"
)

// reallinkTestEnv 聚合链路复验处理器测试所需的实例与捕获器。
type reallinkTestEnv struct {
	// handlers 是被测处理器。
	handlers *reallinkHandlers
	// store 是配置存储。
	store *config.Store
	// state 是共享的最近非标结果内存态。
	state *nsbState
	// broadcaster 捕获全部广播。
	broadcaster *recordingBroadcaster
	// logs 是系统日志总线。
	logs *LogHub
}

// newReallinkTestEnv 构造默认配置、记录型广播器与链路复验处理器，并替换拨号 seam。
//
// 使用隔离运行基准目录，避免成功路径写结果 CSV 污染仓库目录；filter 默认不触网，
// 由各用例替换为确定性假实现。
func newReallinkTestEnv(t *testing.T) *reallinkTestEnv {
	t.Helper()
	cleanupResultBase(t, config.Default().Output.Export.File)
	b := newRecordingBroadcaster(256)
	logs := NewLogHub(b, nil)
	store := config.NewStore(filepath.Join(t.TempDir(), "cfdata-config.json"), config.Default())
	ctrl := NewTaskController(nil, b, logs, nil)
	state := &nsbState{}
	h := newReallinkHandlers(ctrl, store, logs, nil, state)
	h.dialerFor = func(config.File) *netx.Dialer { return netx.NewDialer(0, nil) }
	return &reallinkTestEnv{handlers: h, store: store, state: state, broadcaster: b, logs: logs}
}

// waitStartingReset 在超时内等待 starting 标记复位。
func waitStartingReset(t *testing.T, h *reallinkHandlers) {
	t.Helper()
	if !waitingFor(testWaitTimeout, func() bool { return !h.starting.Load() }) {
		t.Fatal("starting 标记未复位")
	}
}

// TestReallinkStartEmptyTargetsWarns 验证最近非标结果为空时只写 warn、不启动任务。
func TestReallinkStartEmptyTargetsWarns(t *testing.T) {
	env := newReallinkTestEnv(t)
	called := false
	env.handlers.filter = func(context.Context, []model.IPTestResult, reallink.Options) (reallink.Result, error) {
		called = true
		return reallink.Result{}, nil
	}
	if err := env.handlers.handleStart(context.Background(), Envelope{}); err != nil {
		t.Fatalf("handleStart 不应返回错误: %v", err)
	}
	entry := decodeLogEnvelope(t, env.broadcaster.waitType(t, TypeSystemLog))
	if entry.Level != LogLevelWarn || entry.Scope != reallinkLogScope || entry.Message != reallinkNoTargetMessage {
		t.Fatalf("空目标日志异常: %+v", entry)
	}
	if called || env.handlers.ctrl.AnyRunning() {
		t.Fatal("空目标不应启动复验任务")
	}
	waitStartingReset(t, env.handlers)
}

// TestReallinkStartSuccessKeepsOnlyKept 验证成功时状态/CSV 用保留项替换，且仅对
// kept 广播 reallink/result，完成快照含保留/剔除计数。
func TestReallinkStartSuccessKeepsOnlyKept(t *testing.T) {
	env := newReallinkTestEnv(t)
	targets := []model.IPTestResult{
		{IP: "1.1.1.1", Port: 443, DataCenter: "HKG"},
		{IP: "2.2.2.2", Port: 443, DataCenter: "SJC"},
	}
	env.state.set(targets)
	kept := []model.IPTestResult{targets[0]}
	removed := []model.IPTestResult{targets[1]}
	var gotTargets []model.IPTestResult
	env.handlers.filter = func(_ context.Context, got []model.IPTestResult, opts reallink.Options) (reallink.Result, error) {
		gotTargets = append([]model.IPTestResult(nil), got...)
		if opts.Host != "probe.test" || opts.Threads != reallinkThreads {
			t.Errorf("复验参数未按固定并发/配置应用: host=%q threads=%d", opts.Host, opts.Threads)
		}
		if opts.OnProgress != nil {
			opts.OnProgress(1, 2)
			opts.OnProgress(2, 2)
		}
		return reallink.Result{
			Kept:    kept,
			Removed: removed,
			Failures: []reallink.Failure{
				{IP: "2.2.2.2", Port: 443, Reason: "http_bad_status", Detail: "status=503, body=busy"},
			},
		}, nil
	}
	payload := `{"config":{"nsb":{"threads":3,"relinkHost":"probe.test"}}}`
	if err := env.handlers.handleStart(context.Background(), Envelope{Data: json.RawMessage(payload)}); err != nil {
		t.Fatalf("handleStart 不应返回错误: %v", err)
	}
	envs := env.broadcaster.waitTypes(t, TypeReallinkResult, TypeNSBCSVHeader, TypeNSBCSVComplete, "reallink/complete", TypeTaskEnded)
	waitManagerIdle(t, env.handlers.ctrl.manager)
	assertReallinkSuccessKeepsOnlyKept(t, env, envs, targets, gotTargets)
}

// assertReallinkSuccessKeepsOnlyKept 校验链式复验成功后的目标数、共享 state 被保留项
// 整体替换、仅对 kept 广播结果、CSV 重写、完成快照计数与事件顺序契约。
func assertReallinkSuccessKeepsOnlyKept(
	t *testing.T,
	env *reallinkTestEnv,
	envs map[string]Envelope,
	targets []model.IPTestResult,
	gotTargets []model.IPTestResult,
) {
	t.Helper()
	assertReallinkTargetsAndState(t, env, targets, gotTargets)
	assertReallinkResultAndCSV(t, env, envs)
	assertReallinkCompleteSnapshot(t, env, envs)
	assertReallinkEventOrder(t, env)
}

// assertReallinkTargetsAndState 校验传给 filter 的目标守恒且共享 state 已被保留项替换。
func assertReallinkTargetsAndState(
	t *testing.T,
	env *reallinkTestEnv,
	targets []model.IPTestResult,
	gotTargets []model.IPTestResult,
) {
	t.Helper()
	if len(gotTargets) != len(targets) {
		t.Fatalf("复验目标数量 = %d，期望 %d", len(gotTargets), len(targets))
	}

	// 状态被保留项整体替换。
	if got := env.state.last(); len(got) != 1 || got[0].IP != "1.1.1.1" {
		t.Fatalf("state 未被保留项替换: %+v", got)
	}
}

// assertReallinkResultAndCSV 校验仅对 kept 广播 reallink/result 且最近非标 CSV 被重写。
func assertReallinkResultAndCSV(t *testing.T, env *reallinkTestEnv, envs map[string]Envelope) {
	t.Helper()
	// 仅对 kept 广播 reallink/result。
	results := envelopesOfType(env.broadcaster, TypeReallinkResult)
	if len(results) != 1 {
		t.Fatalf("reallink/result 数量 = %d，期望 1", len(results))
	}
	var resultPayload nsbResultPayload
	if err := json.Unmarshal(results[0].Data, &resultPayload); err != nil {
		t.Fatalf("解析 reallink/result 失败: %v", err)
	}
	if resultPayload.Result.IP != "1.1.1.1" {
		t.Fatalf("reallink/result 应仅含 kept，实际 %+v", resultPayload.Result)
	}

	// 最近非标 CSV 被保留项重写。
	var csv model.CSVCompletePayload
	if err := json.Unmarshal(envs[TypeNSBCSVComplete].Data, &csv); err != nil {
		t.Fatalf("解析 nsb/csv_complete 失败: %v", err)
	}
	if csv.Status != "success" || !strings.HasSuffix(csv.File, "-nsb.csv") || len(csv.Rows) != 1 {
		t.Fatalf("复验 CSV 事件异常: %+v", csv)
	}
}

// assertReallinkCompleteSnapshot 校验完成快照计数/参数消息与脱敏摘要日志。
func assertReallinkCompleteSnapshot(t *testing.T, env *reallinkTestEnv, envs map[string]Envelope) {
	t.Helper()
	// 完成快照含保留/剔除计数。
	var complete taskEndedPayload
	if err := json.Unmarshal(envs["reallink/complete"].Data, &complete); err != nil {
		t.Fatalf("解析 reallink/complete 失败: %v", err)
	}
	if complete.Snapshot.Mode != "reallink" || complete.Snapshot.Phase != "链路复验完成" ||
		complete.Snapshot.ResultCount != 1 || complete.Snapshot.ScanSuccess != 1 ||
		complete.Snapshot.ScanFailed != 1 || complete.Snapshot.ScanTotal != 2 {
		t.Fatalf("完成快照异常: %+v", complete.Snapshot)
	}
	if complete.Snapshot.Message != "链路复验完成，保留 1 个，剔除 1 个（http_bad_status 1）" {
		t.Fatalf("完成消息应含原因计数摘要，实际 %q", complete.Snapshot.Message)
	}
	if got := complete.Snapshot.Params["threads"]; got != float64(reallinkThreads) {
		t.Fatalf("快照参数 threads = %v，期望固定 %d", got, reallinkThreads)
	}
	if got := complete.Snapshot.Params["host"]; got != "probe.test" {
		t.Fatalf("快照参数 host = %v，期望自定义域名 probe.test", got)
	}
	var foundSummaryLog bool
	for _, logged := range envelopesOfType(env.broadcaster, TypeSystemLog) {
		entry := decodeLogEnvelope(t, logged)
		if entry.Scope == reallinkLogScope && strings.Contains(entry.Message, "http_bad_status 1") {
			foundSummaryLog = true
		}
	}
	if !foundSummaryLog {
		t.Fatal("成功路径应经 system/log 输出剔除原因计数摘要")
	}
}

// assertReallinkEventOrder 校验事件顺序契约：reallink/result 先于 CSV complete，
// CSV complete 先于 reallink/complete。
func assertReallinkEventOrder(t *testing.T, env *reallinkTestEnv) {
	t.Helper()
	indexOf := func(typ string) int {
		env.broadcaster.mu.Lock()
		defer env.broadcaster.mu.Unlock()
		for i, e := range env.broadcaster.envs {
			if e.Type == typ {
				return i
			}
		}
		return -1
	}
	resultIdx, csvIdx, completeIdx := indexOf(TypeReallinkResult), indexOf(TypeNSBCSVComplete), indexOf("reallink/complete")
	if resultIdx < 0 || csvIdx < 0 || completeIdx < 0 {
		t.Fatalf("缺少顺序事件: result=%d csv=%d complete=%d", resultIdx, csvIdx, completeIdx)
	}
	if !(resultIdx < csvIdx && csvIdx < completeIdx) {
		t.Fatalf("事件顺序应为 result<csv<complete，实际 result=%d csv=%d complete=%d", resultIdx, csvIdx, completeIdx)
	}
}

// TestReallinkStartRateLimitStopsWithoutApplying 验证连续 429 提前停止视为未完成：
// 不替换共享状态/CSV、不广播 reallink/result，写固定限流日志与失败快照（含安全计数），
// 且不泄露失败 detail 中的敏感原文。
func TestReallinkStartRateLimitStopsWithoutApplying(t *testing.T) {
	env := newReallinkTestEnv(t)
	initial := []model.IPTestResult{
		{IP: "9.9.9.9", Port: 443},
		{IP: "8.8.8.8", Port: 443},
		{IP: "7.7.7.7", Port: 443},
		{IP: "6.6.6.6", Port: 443},
	}
	env.state.set(initial)
	env.handlers.filter = func(_ context.Context, _ []model.IPTestResult, opts reallink.Options) (reallink.Result, error) {
		if opts.Threads != reallinkThreads {
			t.Errorf("限流用例下复验并发 = %d，期望固定 %d", opts.Threads, reallinkThreads)
		}
		return reallink.Result{
			Kept: []model.IPTestResult{initial[0]},
			Removed: []model.IPTestResult{
				initial[1], initial[2], initial[3],
			},
			Failures: []reallink.Failure{
				{IP: "8.8.8.8", Port: 443, Reason: "rate_limited", Detail: "status=429, body=secret.example credential"},
				{IP: "7.7.7.7", Port: 443, Reason: "rate_limited", Detail: "status=429"},
				{IP: "6.6.6.6", Port: 443, Reason: "rate_limited", Detail: "status=429"},
			},
			RateLimited:    true,
			RateLimitCount: 3,
		}, nil
	}
	if err := env.handlers.handleStart(context.Background(), Envelope{}); err != nil {
		t.Fatalf("handleStart 不应返回错误: %v", err)
	}
	envs := env.broadcaster.waitTypes(t, "reallink/complete", TypeTaskEnded)
	waitManagerIdle(t, env.handlers.ctrl.manager)

	var complete taskEndedPayload
	if err := json.Unmarshal(envs["reallink/complete"].Data, &complete); err != nil {
		t.Fatalf("解析 reallink/complete 失败: %v", err)
	}
	if complete.Outcome != "complete" || complete.Snapshot.Phase != "链路复验失败" {
		t.Fatalf("限流提前停止应以 complete+链路复验失败结束: %+v", complete)
	}
	message := complete.Snapshot.Message
	for _, want := range []string{
		"链路复验触发速率限制，已停止，请稍后重试或更换网络环境",
		"已复验 4/4，保留 1 个，剔除 3 个，限流 3 次",
		"rate_limited 3",
	} {
		if !strings.Contains(message, want) {
			t.Fatalf("限流快照消息缺少 %q: %q", want, message)
		}
	}
	if strings.Contains(message, "secret.example") || strings.Contains(message, "credential") {
		t.Fatalf("限流快照消息不得泄露失败 detail: %q", message)
	}
	assertRateLimitNotApplied(t, env, initial)
}

// assertRateLimitNotApplied 校验限流提前停止不应用部分结果：共享状态/CSV/结果事件
// 保持原样，并输出固定安全限流日志（含计数摘要、不泄露失败 detail 原文）。
func assertRateLimitNotApplied(t *testing.T, env *reallinkTestEnv, initial []model.IPTestResult) {
	t.Helper()
	// 不应用部分结果：共享状态、CSV 与结果事件均保持原样。
	if got := env.state.last(); len(got) != len(initial) || got[0].IP != "9.9.9.9" {
		t.Fatalf("限流提前停止不应改写共享 state: %+v", got)
	}
	if n := len(envelopesOfType(env.broadcaster, TypeReallinkResult)); n != 0 {
		t.Fatalf("限流提前停止不应广播 reallink/result，实际 %d 条", n)
	}
	if n := len(envelopesOfType(env.broadcaster, TypeNSBCSVComplete)); n != 0 {
		t.Fatalf("限流提前停止不应广播 CSV 完成事件，实际 %d 条", n)
	}
	// 固定安全限流日志可见且含计数摘要，不泄露原文。
	logs := envelopesOfType(env.broadcaster, TypeSystemLog)
	if len(logs) != 1 {
		t.Fatalf("限流提前停止应只写一条 system/log，实际 %d 条", len(logs))
	}
	entry := decodeLogEnvelope(t, logs[0])
	if entry.Level != LogLevelWarn || entry.Scope != reallinkLogScope {
		t.Fatalf("限流日志级别/域异常: %+v", entry)
	}
	for _, want := range []string{
		"检测到触发速率限制，请稍后重试或更换网络环境",
		"已复验 4/4，保留 1 个，剔除 3 个，限流 3 次",
		"rate_limited 3",
	} {
		if !strings.Contains(entry.Message, want) {
			t.Fatalf("限流日志缺少 %q: %q", want, entry.Message)
		}
	}
	if strings.Contains(entry.Message, "secret.example") || strings.Contains(entry.Message, "credential") {
		t.Fatalf("限流日志不得泄露失败 detail: %q", entry.Message)
	}
}

// TestReallinkStartFailureSkipsStateAndCSV 验证复验执行失败时（ctx 未取消）不广播
// reallink/result、不广播 CSV 完成事件、不改写共享 state，且完成快照为固定失败文案。
func TestReallinkStartFailureSkipsStateAndCSV(t *testing.T) {
	env := newReallinkTestEnv(t)
	initial := []model.IPTestResult{{IP: "9.9.9.9", Port: 443}}
	env.state.set(initial)
	env.handlers.filter = func(context.Context, []model.IPTestResult, reallink.Options) (reallink.Result, error) {
		return reallink.Result{}, errors.New("复验失败")
	}
	if err := env.handlers.handleStart(context.Background(), Envelope{}); err != nil {
		t.Fatalf("handleStart 不应返回错误: %v", err)
	}
	envs := env.broadcaster.waitTypes(t, "reallink/complete", TypeTaskEnded)
	waitManagerIdle(t, env.handlers.ctrl.manager)

	var complete taskEndedPayload
	if err := json.Unmarshal(envs["reallink/complete"].Data, &complete); err != nil {
		t.Fatalf("解析 reallink/complete 失败: %v", err)
	}
	if complete.Snapshot.Phase != "链路复验失败" || complete.Snapshot.Message != reallinkFailedMessage {
		t.Fatalf("失败快照异常: %+v", complete.Snapshot)
	}
	// 失败路径既不改写共享 state，也不下发结果或 CSV。
	if got := env.state.last(); len(got) != 1 || got[0].IP != "9.9.9.9" {
		t.Fatalf("失败不应改写共享 state: %+v", got)
	}
	if n := len(envelopesOfType(env.broadcaster, TypeReallinkResult)); n != 0 {
		t.Fatalf("失败不应广播 reallink/result，实际 %d 条", n)
	}
	if n := len(envelopesOfType(env.broadcaster, TypeNSBCSVComplete)); n != 0 {
		t.Fatalf("失败不应广播 CSV 完成事件，实际 %d 条", n)
	}
}

// TestReallinkStartCancelKeepsState 验证取消时不更新状态/CSV、不广播结果。
func TestReallinkStartCancelKeepsState(t *testing.T) {
	env := newReallinkTestEnv(t)
	initial := []model.IPTestResult{{IP: "9.9.9.9", Port: 443}}
	env.state.set(initial)
	started := make(chan struct{})
	env.handlers.filter = func(ctx context.Context, _ []model.IPTestResult, _ reallink.Options) (reallink.Result, error) {
		close(started)
		<-ctx.Done()
		// 取消时 legacy 语义保留全部；这里返回一个与初始状态不同的集合以验证不落状态。
		return reallink.Result{Kept: []model.IPTestResult{{IP: "8.8.8.8", Port: 443}}}, ctx.Err()
	}
	if err := env.handlers.handleStart(context.Background(), Envelope{}); err != nil {
		t.Fatalf("handleStart 不应返回错误: %v", err)
	}
	select {
	case <-started:
	case <-time.After(testWaitTimeout):
		t.Fatal("复验任务未启动")
	}
	env.handlers.ctrl.Stop(false)
	env.broadcaster.waitTypes(t, TypeTaskEnded, "reallink/complete")
	waitManagerIdle(t, env.handlers.ctrl.manager)

	if got := env.state.last(); len(got) != 1 || got[0].IP != "9.9.9.9" {
		t.Fatalf("取消不应更新 state: %+v", got)
	}
	if n := len(envelopesOfType(env.broadcaster, TypeNSBCSVComplete)); n != 0 {
		t.Fatalf("取消不应广播结果 CSV，实际 %d 条", n)
	}
	if n := len(envelopesOfType(env.broadcaster, TypeReallinkResult)); n != 0 {
		t.Fatalf("取消不应广播 reallink/result，实际 %d 条", n)
	}
	// 取消路径不得写失败日志（区分取消与失败路径）。
	for _, logged := range envelopesOfType(env.broadcaster, TypeSystemLog) {
		entry := decodeLogEnvelope(t, logged)
		if entry.Level == LogLevelError && entry.Message == reallinkFailedMessage {
			t.Fatalf("取消不应写失败日志: %+v", entry)
		}
	}
}

// TestReallinkStartValidationFailureLogs 验证参数校验失败写固定 error 日志、不启动
// 任务、不占用 starting 标记，且不调用 filter。
func TestReallinkStartValidationFailureLogs(t *testing.T) {
	env := newReallinkTestEnv(t)
	called := false
	env.handlers.filter = func(context.Context, []model.IPTestResult, reallink.Options) (reallink.Result, error) {
		called = true
		return reallink.Result{}, nil
	}
	// nsb.threads=0 会被 config.Validate 拒绝，触发 handleStart 的校验失败分支。
	payload := `{"config":{"nsb":{"threads":0}}}`
	if err := env.handlers.handleStart(context.Background(), Envelope{Data: json.RawMessage(payload)}); err != nil {
		t.Fatalf("校验失败不应返回错误: %v", err)
	}
	entry := decodeLogEnvelope(t, env.broadcaster.waitType(t, TypeSystemLog))
	if entry.Level != LogLevelError || entry.Scope != reallinkLogScope || entry.Message != reallinkValidateMessage {
		t.Fatalf("校验失败日志异常: %+v", entry)
	}
	if called || env.handlers.ctrl.AnyRunning() {
		t.Fatal("校验失败不应启动复验任务")
	}
	if env.handlers.starting.Load() {
		t.Fatal("校验失败不应占用 starting 标记")
	}
}

// TestReallinkStartBusyKeepsCurrent 验证已有任务运行时只写 warn 且不启动复验。
func TestReallinkStartBusyKeepsCurrent(t *testing.T) {
	env := newReallinkTestEnv(t)
	release := make(chan struct{})
	if !env.handlers.ctrl.Start(context.Background(), "当前任务", "official", nil, func(context.Context, *task.Session) {
		<-release
	}) {
		t.Fatal("预置任务 Start 应成功")
	}
	called := false
	env.handlers.filter = func(context.Context, []model.IPTestResult, reallink.Options) (reallink.Result, error) {
		called = true
		return reallink.Result{}, nil
	}
	if err := env.handlers.handleStart(context.Background(), Envelope{}); err != nil {
		t.Fatalf("busy 时 handleStart 不应返回错误: %v", err)
	}
	entry := decodeLogEnvelope(t, env.broadcaster.waitType(t, TypeSystemLog))
	if entry.Level != LogLevelWarn || entry.Scope != reallinkLogScope || entry.Message != reallinkBusyMessage {
		t.Fatalf("busy 日志异常: %+v", entry)
	}
	if called {
		t.Fatal("busy 时不应执行复验")
	}
	if snapshot, ok := env.handlers.ctrl.Snapshot(); !ok || snapshot.Label != "当前任务" {
		t.Fatalf("busy 不应替换当前任务: ok=%t snapshot=%+v", ok, snapshot)
	}
	close(release)
	waitManagerIdle(t, env.handlers.ctrl.manager)
}

// TestReallinkStartHostResolution 验证探针域名在启动前解析为真实域名：
// auto/空串/旧字面内置域名回退内置，自定义域名保留，且绝不以代号 auto 传给 filter。
func TestReallinkStartHostResolution(t *testing.T) {
	cases := []struct {
		name    string
		payload string
		want    string
	}{
		{
			name:    "代号 auto",
			payload: `{"config":{"nsb":{"relinkHost":"auto"}}}`,
			want:    config.DefaultRelinkHost,
		},
		{
			name:    "空串回退内置",
			payload: `{"config":{"nsb":{"relinkHost":""}}}`,
			want:    config.DefaultRelinkHost,
		},
		{
			name:    "旧字面内置域名兼容",
			payload: `{"config":{"nsb":{"relinkHost":" PROBE.609909.XYZ "}}}`,
			want:    config.DefaultRelinkHost,
		},
		{
			name:    "自定义域名保留",
			payload: `{"config":{"nsb":{"relinkHost":" probe.custom.example "}}}`,
			want:    "probe.custom.example",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newReallinkTestEnv(t)
			targets := []model.IPTestResult{{IP: "1.1.1.1", Port: 443}}
			env.state.set(targets)
			var gotHost string
			env.handlers.filter = func(_ context.Context, got []model.IPTestResult, opts reallink.Options) (reallink.Result, error) {
				gotHost = opts.Host
				return reallink.Result{Kept: got}, nil
			}
			if err := env.handlers.handleStart(context.Background(), Envelope{Data: json.RawMessage(tc.payload)}); err != nil {
				t.Fatalf("handleStart 不应返回错误: %v", err)
			}
			envs := env.broadcaster.waitTypes(t, TypeReallinkResult, TypeNSBCSVComplete, "reallink/complete", TypeTaskEnded)
			waitManagerIdle(t, env.handlers.ctrl.manager)
			if gotHost != tc.want {
				t.Fatalf("filter 收到探针域名 = %q，期望 %q", gotHost, tc.want)
			}
			var complete taskEndedPayload
			if err := json.Unmarshal(envs["reallink/complete"].Data, &complete); err != nil {
				t.Fatalf("解析 reallink/complete 失败: %v", err)
			}
			if got := complete.Snapshot.Params["host"]; got != tc.want {
				t.Fatalf("快照参数 host = %v，期望 %q", got, tc.want)
			}
		})
	}
}

// TestReallinkStartPanicRecovered 验证启动阶段 panic 被 runStart 捕获、写脱敏日志、
// 复位 starting 且不启动任务。
func TestReallinkStartPanicRecovered(t *testing.T) {
	env := newReallinkTestEnv(t)
	// 置 nil 触发 h.state.last() 的 nil 解引用 panic，模拟启动前异常 seam。
	env.handlers.state = nil
	if err := env.handlers.handleStart(context.Background(), Envelope{}); err != nil {
		t.Fatalf("handleStart 不应返回错误: %v", err)
	}
	entry := decodeLogEnvelope(t, env.broadcaster.waitType(t, TypeSystemLog))
	if entry.Level != LogLevelError || entry.Message != reallinkStartFailedMessage {
		t.Fatalf("启动 panic 应写固定失败日志: %+v", entry)
	}
	waitStartingReset(t, env.handlers)
	if env.handlers.ctrl.AnyRunning() {
		t.Fatal("启动 panic 不应启动任务")
	}
}

// TestReallinkTaskPanicRecovered 验证任务体 panic 被 task 层恢复为 panic 结束事件，
// 进程不崩溃。
func TestReallinkTaskPanicRecovered(t *testing.T) {
	env := newReallinkTestEnv(t)
	env.state.set([]model.IPTestResult{{IP: "1.1.1.1", Port: 443}})
	env.handlers.filter = func(context.Context, []model.IPTestResult, reallink.Options) (reallink.Result, error) {
		panic("boom in filter")
	}
	if err := env.handlers.handleStart(context.Background(), Envelope{}); err != nil {
		t.Fatalf("handleStart 不应返回错误: %v", err)
	}
	envs := env.broadcaster.waitTypes(t, TypeTaskEnded, "reallink/complete")
	waitManagerIdle(t, env.handlers.ctrl.manager)

	var complete taskEndedPayload
	if err := json.Unmarshal(envs["reallink/complete"].Data, &complete); err != nil {
		t.Fatalf("解析 reallink/complete 失败: %v", err)
	}
	if complete.Outcome != "panic" {
		t.Fatalf("任务体 panic 应以 panic 结束，实际 %q", complete.Outcome)
	}
}

// TestReallinkStartConcurrentSecondIsBusy 验证启动登记进行中再次 reallink/start
// 会命中 starting 的 CAS 失败分支：只写 busy warn、不重复启动、filter 不被调用。
//
// 通过 beforeStart seam 在 ctrl.Start 之前确定性阻塞首个启动 goroutine，使第二次
// handleStart 必然观察到 starting=true 且任务尚未登记。
func TestReallinkStartConcurrentSecondIsBusy(t *testing.T) {
	env := newReallinkTestEnv(t)
	env.state.set([]model.IPTestResult{{IP: "1.1.1.1", Port: 443}})
	gate := make(chan struct{})
	entered := make(chan struct{})
	env.handlers.beforeStart = func() {
		close(entered)
		<-gate
	}
	called := false
	env.handlers.filter = func(context.Context, []model.IPTestResult, reallink.Options) (reallink.Result, error) {
		called = true
		return reallink.Result{}, nil
	}
	if err := env.handlers.handleStart(context.Background(), Envelope{}); err != nil {
		t.Fatalf("首次 handleStart 不应返回错误: %v", err)
	}
	// 等待首个启动进入 beforeStart：此时 starting=true 且任务尚未 Start。
	select {
	case <-entered:
	case <-time.After(testWaitTimeout):
		t.Fatal("首个启动未进入 beforeStart")
	}
	if env.handlers.ctrl.AnyRunning() {
		t.Fatal("阻塞期间任务不应已登记")
	}
	if err := env.handlers.handleStart(context.Background(), Envelope{}); err != nil {
		t.Fatalf("第二次 handleStart 不应返回错误: %v", err)
	}
	entry := decodeLogEnvelope(t, env.broadcaster.waitType(t, TypeSystemLog))
	if entry.Level != LogLevelWarn || entry.Scope != reallinkLogScope || entry.Message != reallinkBusyMessage {
		t.Fatalf("并发重复发起应写 busy 日志: %+v", entry)
	}
	if called {
		t.Fatal("并发重复发起不应执行复验")
	}
	if env.handlers.ctrl.AnyRunning() {
		t.Fatal("并发重复发起不应启动新任务")
	}
	// 放行并等待首个启动结束，避免 goroutine 泄漏。
	close(gate)
	waitStartingReset(t, env.handlers)
	waitManagerIdle(t, env.handlers.ctrl.manager)
}

// TestReallinkStartCancelledContextSkips 验证连接已取消时 handleStart 不触发 busy/
// CAS、不启动任务，直接返回 nil。
func TestReallinkStartCancelledContextSkips(t *testing.T) {
	env := newReallinkTestEnv(t)
	env.state.set([]model.IPTestResult{{IP: "1.1.1.1", Port: 443}})
	called := false
	env.handlers.filter = func(context.Context, []model.IPTestResult, reallink.Options) (reallink.Result, error) {
		called = true
		return reallink.Result{}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := env.handlers.handleStart(ctx, Envelope{}); err != nil {
		t.Fatalf("已取消连接不应返回错误: %v", err)
	}
	if env.handlers.starting.Load() {
		t.Fatal("已取消连接不应占用 starting 标记")
	}
	if env.handlers.ctrl.AnyRunning() {
		t.Fatal("已取消连接不应启动任务")
	}
	if called {
		t.Fatal("已取消连接不应执行复验")
	}
	if n := len(envelopesOfType(env.broadcaster, TypeSystemLog)); n != 0 {
		t.Fatalf("已取消连接不应写 busy/校验日志，实际 %d 条", n)
	}
}

// TestReallinkRunStartCancelledContextSkipsStart 直接调用 runStart（绕过 handleStart
// 的前置取消检查），验证已取消连接在 ctrl.Start 前返回：不登记任务、不调用 filter。
func TestReallinkRunStartCancelledContextSkipsStart(t *testing.T) {
	env := newReallinkTestEnv(t)
	env.state.set([]model.IPTestResult{{IP: "1.1.1.1", Port: 443}})
	called := false
	env.handlers.filter = func(context.Context, []model.IPTestResult, reallink.Options) (reallink.Result, error) {
		called = true
		return reallink.Result{}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	env.handlers.runStart(ctx, config.Default())
	if env.handlers.ctrl.AnyRunning() {
		t.Fatal("已取消连接 runStart 不应登记任务")
	}
	if called {
		t.Fatal("已取消连接 runStart 不应执行复验")
	}
	// runStart 的 defer 应复位 starting。
	waitStartingReset(t, env.handlers)
}

// TestRegisterReallinkHandlersValidation 验证注册参数校验（含 nil 共享状态）与重复注册错误。
func TestRegisterReallinkHandlersValidation(t *testing.T) {
	env := newReallinkTestEnv(t)
	if err := RegisterReallinkHandlers(nil, env.handlers.ctrl, env.store, env.logs, nil, env.state); err == nil {
		t.Fatal("nil 注册表应返回错误")
	}
	if err := RegisterReallinkHandlers(NewRegistry(), nil, env.store, env.logs, nil, env.state); err == nil {
		t.Fatal("nil 控制器应返回错误")
	}
	if err := RegisterReallinkHandlers(NewRegistry(), env.handlers.ctrl, nil, env.logs, nil, env.state); err == nil {
		t.Fatal("nil 配置存储应返回错误")
	}
	if err := RegisterReallinkHandlers(NewRegistry(), env.handlers.ctrl, env.store, env.logs, nil, nil); err == nil {
		t.Fatal("nil 共享状态应返回错误")
	}

	reg := NewRegistry()
	if err := RegisterReallinkHandlers(reg, env.handlers.ctrl, env.store, env.logs, nil, env.state); err != nil {
		t.Fatalf("首次注册失败: %v", err)
	}
	if err := RegisterReallinkHandlers(reg, env.handlers.ctrl, env.store, env.logs, nil, env.state); err == nil {
		t.Fatal("重复注册应返回错误")
	}
}

// TestReallinkRegistryDispatch 验证注册入口闭包把连接级 ctx 透传给处理器。
//
// 生产入口 register 在 c!=nil 时用 c.Context() 覆盖入参 ctx；这里用已取消的连接
// ctx + 正常入参 ctx 分发，若处理器错误地使用入参 ctx 就会启动任务，故以
// filter 未被调用、无任务运行证明走的是连接 ctx。nil 连接分支使用入参 ctx，
// 正常启动以证明该分支可达。
func TestReallinkRegistryDispatch(t *testing.T) {
	t.Run("连接已取消则跳过", func(t *testing.T) {
		env := newReallinkTestEnv(t)
		env.state.set([]model.IPTestResult{{IP: "1.1.1.1", Port: 443}})
		called := false
		env.handlers.filter = func(context.Context, []model.IPTestResult, reallink.Options) (reallink.Result, error) {
			called = true
			return reallink.Result{}, nil
		}
		// 阻塞启动 goroutine，使错误实现（误用入参 ctx）留下的 starting=true 稳定可观测；
		// 正确实现根本不会进入 runStart，beforeStart 不会被调用。
		gate := make(chan struct{})
		defer close(gate)
		env.handlers.beforeStart = func() { <-gate }
		reg := NewRegistry()
		if err := env.handlers.register(reg); err != nil {
			t.Fatalf("注册失败: %v", err)
		}
		connCtx, cancel := context.WithCancel(context.Background())
		cancel()
		client := &Client{ctx: connCtx}
		if err := reg.Dispatch(context.Background(), client, Envelope{Type: TypeReallinkStart}); err != nil {
			t.Fatalf("Dispatch 不应返回错误: %v", err)
		}
		// handleStart 的 starting CAS 在读循环内同步执行：若误用入参 ctx 会立即占用；
		// 正确使用连接 ctx 时在 CAS 之前早退，starting 恒为 false。
		if env.handlers.starting.Load() {
			t.Fatal("连接已取消不应占用 starting（处理器应使用连接 ctx 而非入参 ctx）")
		}
		if called {
			t.Fatal("连接已取消不应执行 filter")
		}
		if env.handlers.ctrl.AnyRunning() {
			t.Fatal("连接已取消不应启动任务")
		}
	})

	t.Run("nil 连接使用入参 ctx 可启动", func(t *testing.T) {
		env := newReallinkTestEnv(t)
		targets := []model.IPTestResult{{IP: "1.1.1.1", Port: 443}}
		env.state.set(targets)
		env.handlers.filter = func(_ context.Context, got []model.IPTestResult, _ reallink.Options) (reallink.Result, error) {
			return reallink.Result{Kept: got}, nil
		}
		reg := NewRegistry()
		if err := env.handlers.register(reg); err != nil {
			t.Fatalf("注册失败: %v", err)
		}
		if err := reg.Dispatch(context.Background(), nil, Envelope{Type: TypeReallinkStart}); err != nil {
			t.Fatalf("Dispatch 不应返回错误: %v", err)
		}
		env.broadcaster.waitTypes(t, "reallink/complete", TypeTaskEnded)
		waitManagerIdle(t, env.handlers.ctrl.manager)
	})
}

// TestReallinkPostFilterCancelKeepsState 验证 filter 返回后、入队与 stop drain 之前
// 被取消时不会越过 stop() 后的取消守卫：内存态保持原值、无 CSV 完成事件、complete
// 不做“链路复验完成”成功快照。
//
// 通过 afterFilter seam 在结果入队前确定性取消任务父 ctx，覆盖 stop() 后
// `if ctx.Err()!=nil { return }` 分支；结果是否已部分入队/广播不作为断言（协议
// 允许取消发生在入队之后，前端以 reallink/complete 的取消语义为准）。
func TestReallinkPostFilterCancelKeepsState(t *testing.T) {
	env := newReallinkTestEnv(t)
	targets := []model.IPTestResult{
		{IP: "9.9.9.9", Port: 443},
		{IP: "7.7.7.7", Port: 443},
	}
	env.state.set(targets)
	kept := []model.IPTestResult{{IP: "8.8.8.8", Port: 443}}
	env.handlers.filter = func(context.Context, []model.IPTestResult, reallink.Options) (reallink.Result, error) {
		return reallink.Result{Kept: kept, Removed: targets}, nil
	}
	taskCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	env.handlers.afterFilter = cancel
	if !env.handlers.ctrl.Start(taskCtx, reallinkLabel, "reallink", nil, func(ctx context.Context, session *task.Session) {
		env.handlers.runReallinkTask(ctx, session, config.Default(), targets, config.ResolveRelinkHost(config.Default().NSB.RelinkHost))
	}) {
		t.Fatal("任务应启动")
	}
	envs := env.broadcaster.waitTypes(t, "reallink/complete", TypeTaskEnded)
	waitManagerIdle(t, env.handlers.ctrl.manager)

	// 后置取消守卫：drain 期间取消不得用保留项替换内存态。
	if got := env.state.last(); len(got) != len(targets) || got[0].IP != "9.9.9.9" {
		t.Fatalf("drain 期间取消不应更新 state: %+v", got)
	}
	if n := len(envelopesOfType(env.broadcaster, TypeNSBCSVComplete)); n != 0 {
		t.Fatalf("drain 期间取消不应广播 CSV 完成事件，实际 %d 条", n)
	}
	var complete taskEndedPayload
	if err := json.Unmarshal(envs["reallink/complete"].Data, &complete); err != nil {
		t.Fatalf("解析 reallink/complete 失败: %v", err)
	}
	if complete.Snapshot.Phase == "链路复验完成" {
		t.Fatalf("取消不应写成功快照: %+v", complete.Snapshot)
	}
}

// TestReallinkConsumesSharedNSBState 验证 reallink/start 复用 NSB 处理器写入的同一
// *nsbState：先让 NSB 成功扫描写入状态，再用同一个 state 构造 reallink 处理器，
// filter 收到的目标应等于 NSB 结果，证明共享内存态被 reallink 消费。
//
// 历史偶发：首轮全量 -race 下曾因 2s 等待边界与通道丢弃超时；等待已改为基于
// envs 记录 + 10s 裕量。本地压力回归命令（不新增长耗时用例）：
//
//	CGO_ENABLED=1 /usr/local/go/bin/go test -race -count=300 -run TestReallinkConsumesSharedNSBState ./internal/transport/ws
//	CGO_ENABLED=1 /usr/local/go/bin/go test -race -count=10 ./internal/transport/ws
func TestReallinkConsumesSharedNSBState(t *testing.T) {
	nsbEnv := newNSBTestEnv(t)
	scanned := []model.IPTestResult{
		{IP: "1.1.1.1", Port: 443, DataCenter: "HKG"},
		{IP: "2.2.2.2", Port: 443, DataCenter: "SJC"},
	}
	nsbEnv.handlers.runNSB = func(context.Context, scan.NSBOptions) ([]model.IPTestResult, error) {
		return scanned, nil
	}
	if err := nsbEnv.handlers.handleStart(context.Background(), Envelope{}); err != nil {
		t.Fatalf("nsb handleStart 不应返回错误: %v", err)
	}
	nsbEnv.broadcaster.waitTypes(t, TypeNSBComplete, TypeTaskEnded)
	waitManagerIdle(t, nsbEnv.handlers.ctrl.manager)
	if got := nsbEnv.handlers.state.last(); len(got) != len(scanned) {
		t.Fatalf("NSB 未写入共享 state: %+v", got)
	}

	// 用 NSB 处理器返回的同一 state 实例构造 reallink 处理器。
	h := newReallinkHandlers(nsbEnv.handlers.ctrl, nsbEnv.store, nsbEnv.logs, nil, nsbEnv.handlers.state)
	h.dialerFor = func(config.File) *netx.Dialer { return netx.NewDialer(0, nil) }
	var gotTargets []model.IPTestResult
	h.filter = func(_ context.Context, targets []model.IPTestResult, _ reallink.Options) (reallink.Result, error) {
		gotTargets = append([]model.IPTestResult(nil), targets...)
		return reallink.Result{Kept: targets}, nil
	}
	if err := h.handleStart(context.Background(), Envelope{}); err != nil {
		t.Fatalf("reallink handleStart 不应返回错误: %v", err)
	}
	nsbEnv.broadcaster.waitTypes(t, "reallink/complete", TypeTaskEnded)
	waitManagerIdle(t, nsbEnv.handlers.ctrl.manager)

	if len(gotTargets) != len(scanned) {
		t.Fatalf("reallink 目标数量 = %d，期望 %d", len(gotTargets), len(scanned))
	}
	for i := range scanned {
		if gotTargets[i].IP != scanned[i].IP || gotTargets[i].Port != scanned[i].Port {
			t.Fatalf("reallink 目标[%d] = %+v，期望 %+v", i, gotTargets[i], scanned[i])
		}
	}
}
