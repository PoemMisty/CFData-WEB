package ws

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/task"
)

// decodeSnapshotEnvelope 解析 task/snapshot 的信封并返回负载。
func decodeSnapshotEnvelope(t *testing.T, env Envelope) taskSnapshotPayload {
	t.Helper()
	if env.Type != TypeTaskSnapshot || env.ID != "" {
		t.Fatalf("task/snapshot 信封异常: %+v", env)
	}
	var payload taskSnapshotPayload
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析 task/snapshot 失败: %v", err)
	}
	return payload
}

// decodeEndedEnvelope 解析 task/ended 的信封并返回负载。
func decodeEndedEnvelope(t *testing.T, env Envelope) taskEndedPayload {
	t.Helper()
	if env.Type != TypeTaskEnded || env.ID != "" {
		t.Fatalf("task/ended 信封异常: %+v", env)
	}
	var payload taskEndedPayload
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析 task/ended 失败: %v", err)
	}
	return payload
}

// waitManagerIdle 在超时内等待 Manager 无运行任务，用于清理外部会话。
//
// 超时使用 testWaitTimeout（10s），为 -race/CI 高负载下的调度延迟留出裕量。
func waitManagerIdle(t *testing.T, m *task.Manager) {
	t.Helper()
	deadline := time.After(testWaitTimeout)
	for m.AnyRunning() {
		select {
		case <-deadline:
			t.Fatal("Manager 未在超时内空闲")
		case <-time.After(5 * time.Millisecond):
		}
	}
}

// gatedBroadcaster 包装 recordingBroadcaster，并阻塞第一次广播直到显式释放。
//
// 用于确定性构造 Start 的 starting 窗口：初始快照广播被卡住时 Session.Start
// 尚未返回，测试可在该窗口调用 Stop 验证 pendingStop 行为。后续广播不再阻塞。
type gatedBroadcaster struct {
	// inner 负责实际的记录与通道投递。
	inner *recordingBroadcaster
	// started 在第一次广播开始时关闭，通知测试已进入 starting 窗口。
	started chan struct{}
	// release 关闭后放行第一次广播。
	release chan struct{}
	// mu 保护 gated，保证只有第一次广播阻塞。
	mu sync.Mutex
	// gated 表示第一次广播已被占用。
	gated bool
}

// newGatedBroadcaster 创建门控广播器。
func newGatedBroadcaster(size int) *gatedBroadcaster {
	return &gatedBroadcaster{
		inner:   newRecordingBroadcaster(size),
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
}

// Broadcast 阻塞第一次调用直到 release 关闭，之后委托 inner 记录。
func (g *gatedBroadcaster) Broadcast(ctx context.Context, env Envelope) {
	g.mu.Lock()
	first := !g.gated
	if first {
		g.gated = true
	}
	g.mu.Unlock()
	if first {
		close(g.started)
		<-g.release
	}
	g.inner.Broadcast(ctx, env)
}

// startTaskInWindow 在后台启动任务并在 g.started 后返回 Start 结果通道。
func startTaskInWindow(t *testing.T, ctrl *TaskController, g *gatedBroadcaster) <-chan bool {
	t.Helper()
	done := make(chan bool, 1)
	go func() {
		done <- ctrl.Start(context.Background(), "窗口任务", "official", nil, func(ctx context.Context, _ *task.Session) {
			<-ctx.Done()
		})
	}()
	select {
	case <-g.started:
	case <-time.After(testWaitTimeout):
		t.Fatal("未进入 starting 窗口")
	}
	return done
}

// waitStartResult 等待后台 Start 返回，并断言成功。
func waitStartResult(t *testing.T, done <-chan bool) {
	t.Helper()
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("Start 应成功")
		}
	case <-time.After(testWaitTimeout):
		t.Fatal("Start 未在超时内返回")
	}
}

// TestTaskControllerStopDuringStartingLogs 验证 starting 窗口的非 silent Stop 挂起补发。
func TestTaskControllerStopDuringStartingLogs(t *testing.T) {
	g := newGatedBroadcaster(32)
	ctrl := NewTaskController(nil, g, NewLogHub(g, nil), nil)
	startDone := startTaskInWindow(t, ctrl, g)

	// Start 仍阻塞在初始快照广播；Stop 应记录 pending 并立即返回 true。
	if !ctrl.Stop(false) {
		t.Fatal("starting 窗口 Stop 应返回 true")
	}
	close(g.release)
	waitStartResult(t, startDone)

	envs := g.inner.waitTypes(t, TypeSystemLog, TypeTaskEnded)
	var entry LogEntry
	if err := json.Unmarshal(envs[TypeSystemLog].Data, &entry); err != nil {
		t.Fatalf("解析 system/log 失败: %v", err)
	}
	if entry.Level != LogLevelInfo || entry.Scope != "task" ||
		entry.Message != "已发送强制终止信号，正在清理当前任务..." {
		t.Fatalf("停止日志异常: %+v", entry)
	}
	ended := decodeEndedEnvelope(t, envs[TypeTaskEnded])
	if ended.Outcome != task.OutcomeStopped.String() {
		t.Fatalf("outcome = %q，期望 stopped", ended.Outcome)
	}
	waitManagerIdle(t, ctrl.manager)
}

// TestTaskControllerStopDuringStartingSilent 验证 starting 窗口的 silent Stop 不写日志。
func TestTaskControllerStopDuringStartingSilent(t *testing.T) {
	g := newGatedBroadcaster(32)
	ctrl := NewTaskController(nil, g, NewLogHub(g, nil), nil)
	startDone := startTaskInWindow(t, ctrl, g)

	if !ctrl.Stop(true) {
		t.Fatal("starting 窗口 silent Stop 应返回 true")
	}
	close(g.release)
	waitStartResult(t, startDone)

	assertTaskEndedWithoutLog(t, g.inner, ctrl)
}

// TestTaskControllerStopBoundSessionInvalid 验证对 nil/未启动会话返回 false 且不写日志。
//
// 直接覆盖 stopBoundSession 的“未发出取消”分支；helper 自身不写日志，这里借
// recordingBroadcaster 断言无 system/log 产生，防止未来把日志下沉进 helper 后
// 在未实际取消时误报。
func TestTaskControllerStopBoundSessionInvalid(t *testing.T) {
	b := newRecordingBroadcaster(4)
	ctrl := NewTaskController(nil, b, NewLogHub(b, nil), nil)

	if ctrl.stopBoundSession(nil, false) {
		t.Fatal("nil 会话不应发出取消")
	}
	idle := task.NewSession(nil, nil)
	if ctrl.stopBoundSession(idle, false) {
		t.Fatal("未启动会话不应发出取消")
	}
	if ctrl.stopBoundSession(idle, true) {
		t.Fatal("未启动会话 silent 也不应发出取消")
	}
	if got := b.count(); got != 0 {
		t.Fatalf("未发出取消时不应写日志，实际广播 %d 条", got)
	}
}

// TestTaskControllerStartSnapshotEndedComplete 验证正常完成路径的快照/结束广播。
func TestTaskControllerStartSnapshotEndedComplete(t *testing.T) {
	b := newRecordingBroadcaster(16)
	ctrl := NewTaskController(nil, b, nil, nil)
	release := make(chan struct{})

	ok := ctrl.Start(context.Background(), "官方扫描", "official", map[string]any{"k": "v"}, func(context.Context, *task.Session) {
		<-release
	})
	if !ok {
		t.Fatal("Start 应成功")
	}
	first := decodeSnapshotEnvelope(t, b.waitType(t, TypeTaskSnapshot))
	if !first.Snapshot.Running || first.Snapshot.Label != "官方扫描" || first.Snapshot.Mode != "official" {
		t.Fatalf("初始快照异常: %+v", first.Snapshot)
	}
	if first.Snapshot.Params["k"] != "v" {
		t.Fatalf("快照未携带参数: %+v", first.Snapshot.Params)
	}
	snapshot, running := ctrl.Snapshot()
	if !running || !snapshot.Running || snapshot.Label != "官方扫描" {
		t.Fatalf("运行中快照异常: running=%t snapshot=%+v", running, snapshot)
	}
	if !ctrl.AnyRunning() {
		t.Fatal("AnyRunning 应为 true")
	}

	close(release)
	ended := decodeEndedEnvelope(t, b.waitType(t, TypeTaskEnded))
	if ended.Outcome != task.OutcomeComplete.String() {
		t.Fatalf("outcome = %q，期望 complete", ended.Outcome)
	}
	if ended.Snapshot.Running {
		t.Fatalf("结束快照不应仍在运行: %+v", ended.Snapshot)
	}
	if ended.Error != "" {
		t.Fatalf("正常完成不应携带 error: %q", ended.Error)
	}
	if _, ok := ctrl.Snapshot(); ok {
		t.Fatal("任务结束后 Snapshot 应返回 false")
	}
	waitManagerIdle(t, ctrl.manager)
}

// TestTaskControllerContextCancelStopped 验证 ctx 取消导致 stopped。
func TestTaskControllerContextCancelStopped(t *testing.T) {
	b := newRecordingBroadcaster(16)
	ctrl := NewTaskController(nil, b, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if !ctrl.Start(ctx, "取消任务", "official", nil, func(ctx context.Context, _ *task.Session) { <-ctx.Done() }) {
		t.Fatal("Start 应成功")
	}
	b.waitType(t, TypeTaskSnapshot)
	cancel()

	ended := decodeEndedEnvelope(t, b.waitType(t, TypeTaskEnded))
	if ended.Outcome != task.OutcomeStopped.String() {
		t.Fatalf("outcome = %q，期望 stopped", ended.Outcome)
	}
	if ended.Snapshot.Running {
		t.Fatalf("结束快照不应仍在运行: %+v", ended.Snapshot)
	}
	if ended.Error != "" {
		t.Fatalf("stopped 不应携带 error: %q", ended.Error)
	}
}

// TestTaskControllerPanicEnded 验证 panic 结束只广播固定文案，原文仅进服务端日志。
func TestTaskControllerPanicEnded(t *testing.T) {
	b := newRecordingBroadcaster(16)
	logf, logs := newLogSink(8)
	ctrl := NewTaskController(nil, b, nil, logf)

	const panicSecret = "boom\nSECRET-token"
	if !ctrl.Start(context.Background(), "panic", "official", nil, func(context.Context, *task.Session) {
		panic(panicSecret)
	}) {
		t.Fatal("Start 应成功")
	}
	b.waitType(t, TypeTaskSnapshot)

	ended := decodeEndedEnvelope(t, b.waitType(t, TypeTaskEnded))
	if ended.Outcome != task.OutcomePanic.String() {
		t.Fatalf("outcome = %q，期望 panic", ended.Outcome)
	}
	if ended.Error != taskPanicErrorMessage {
		t.Fatalf("panic error = %q，期望固定文案 %q", ended.Error, taskPanicErrorMessage)
	}
	if strings.Contains(ended.Error, "SECRET-token") || strings.Contains(ended.Error, "boom") {
		t.Fatalf("panic 原文不应下发: %q", ended.Error)
	}
	if ended.Snapshot.Running {
		t.Fatalf("结束快照不应仍在运行: %+v", ended.Snapshot)
	}

	line := readLogLine(t, logs, "task/ended panic")
	if !strings.Contains(line, "WS task/ended panic:") {
		t.Fatalf("panic 原文日志缺少标记: %q", line)
	}
	if strings.ContainsAny(line, "\r\n") {
		t.Fatalf("panic 日志含未转义换行: %q", line)
	}
	if !strings.Contains(line, `boom\nSECRET-token`) {
		t.Fatalf("panic 日志未含转义后的原文: %q", line)
	}
}

// TestTaskControllerBusyKeepsCurrent 验证 busy 时 Start 返回 false 且不破坏当前会话。
func TestTaskControllerBusyKeepsCurrent(t *testing.T) {
	b := newRecordingBroadcaster(16)
	ctrl := NewTaskController(nil, b, nil, nil)
	release := make(chan struct{})

	if !ctrl.Start(context.Background(), "第一个", "official", nil, func(context.Context, *task.Session) { <-release }) {
		t.Fatal("首个 Start 应成功")
	}
	b.waitType(t, TypeTaskSnapshot)
	if ctrl.Start(context.Background(), "第二个", "nsb", nil, func(context.Context, *task.Session) {}) {
		t.Fatal("busy 时 Start 应返回 false")
	}
	snapshot, running := ctrl.Snapshot()
	if !running || snapshot.Label != "第一个" {
		t.Fatalf("busy Start 破坏了当前会话: running=%t snapshot=%+v", running, snapshot)
	}
	if !ctrl.Stop(true) {
		t.Fatal("清理停止应成功")
	}
	close(release)
	decodeEndedEnvelope(t, b.waitType(t, TypeTaskEnded))
}

// TestTaskControllerExternalSessionBusy 验证底层 Manager 被外部会话占用时清理占位。
func TestTaskControllerExternalSessionBusy(t *testing.T) {
	manager := task.NewManager()
	other := task.NewSession(manager, nil)
	if !other.Start(context.Background(), "other", "official", nil, func(ctx context.Context) { <-ctx.Done() }) {
		t.Fatal("外部会话 Start 应成功")
	}

	b := newRecordingBroadcaster(4)
	ctrl := NewTaskController(manager, b, nil, nil)
	if ctrl.Start(context.Background(), "second", "nsb", nil, func(context.Context, *task.Session) {}) {
		t.Fatal("Manager busy 时 Start 应返回 false")
	}
	if _, ok := ctrl.Snapshot(); ok {
		t.Fatal("失败 Start 不应残留会话")
	}
	other.Stop()
	waitManagerIdle(t, manager)
}

// TestTaskControllerStopNonSilentLogs 验证非 silent 停止输出固定日志且结束为 stopped。
func TestTaskControllerStopNonSilentLogs(t *testing.T) {
	b := newRecordingBroadcaster(32)
	ctrl := NewTaskController(nil, b, NewLogHub(b, nil), nil)
	if !ctrl.Start(context.Background(), "停止", "official", nil, func(ctx context.Context, _ *task.Session) { <-ctx.Done() }) {
		t.Fatal("Start 应成功")
	}
	b.waitType(t, TypeTaskSnapshot)

	if !ctrl.Stop(false) {
		t.Fatal("非 silent Stop 应成功")
	}
	envs := b.waitTypes(t, TypeSystemLog, TypeTaskEnded)
	var entry LogEntry
	if err := json.Unmarshal(envs[TypeSystemLog].Data, &entry); err != nil {
		t.Fatalf("解析 system/log 失败: %v", err)
	}
	if entry.Level != LogLevelInfo || entry.Scope != "task" ||
		entry.Message != "已发送强制终止信号，正在清理当前任务..." {
		t.Fatalf("停止日志异常: %+v", entry)
	}
	ended := decodeEndedEnvelope(t, envs[TypeTaskEnded])
	if ended.Outcome != task.OutcomeStopped.String() {
		t.Fatalf("outcome = %q，期望 stopped", ended.Outcome)
	}
	if ctrl.Stop(false) {
		t.Fatal("无运行任务时 Stop 应返回 false")
	}
}

// TestTaskControllerStopSilentNoLog 验证 silent 停止不产生 system/log。
func TestTaskControllerStopSilentNoLog(t *testing.T) {
	b := newRecordingBroadcaster(32)
	ctrl := NewTaskController(nil, b, NewLogHub(b, nil), nil)
	if !ctrl.Start(context.Background(), "静默停止", "official", nil, func(ctx context.Context, _ *task.Session) { <-ctx.Done() }) {
		t.Fatal("Start 应成功")
	}
	b.waitType(t, TypeTaskSnapshot)
	if !ctrl.Stop(true) {
		t.Fatal("silent Stop 应成功")
	}

	// 基于 envs 记录等待结束并检查，避免通道写满丢弃导致误判或超时。
	b.waitType(t, TypeTaskEnded)
	if logs := envelopesOfType(b, TypeSystemLog); len(logs) != 0 {
		t.Fatalf("silent 停止不应输出日志: %+v", logs[0])
	}
}

// TestTaskControllerNoTask 验证无任务时 Snapshot/Stop/AnyRunning 的返回值。
func TestTaskControllerNoTask(t *testing.T) {
	b := newRecordingBroadcaster(4)
	ctrl := NewTaskController(nil, b, NewLogHub(b, nil), nil)
	if _, ok := ctrl.Snapshot(); ok {
		t.Fatal("无任务时 Snapshot 应返回 false")
	}
	if ctrl.Stop(false) || ctrl.Stop(true) {
		t.Fatal("无任务时 Stop 应返回 false")
	}
	if ctrl.AnyRunning() {
		t.Fatal("无任务时 AnyRunning 应为 false")
	}
	if b.count() != 0 {
		t.Fatalf("无任务操作不应广播，实际 %d 条", b.count())
	}
}

// TestTaskControllerStartWhileStarting 验证 starting 守卫阻止并发 Start。
func TestTaskControllerStartWhileStarting(t *testing.T) {
	ctrl := NewTaskController(nil, nil, nil, nil)
	ctrl.mu.Lock()
	ctrl.starting = true
	ctrl.mu.Unlock()
	if ctrl.Start(context.Background(), "x", "m", nil, func(context.Context, *task.Session) {}) {
		t.Fatal("starting 期间 Start 应返回 false")
	}
}

// TestTaskControllerBroadcastErrors 验证 nil broadcaster 与序列化失败分支。
func TestTaskControllerBroadcastErrors(t *testing.T) {
	b := newRecordingBroadcaster(8)
	ctrl := NewTaskController(nil, b, NewLogHub(b, nil), nil)
	ctrl.broadcast(TypeTaskSnapshot, make(chan int))
	env := b.waitType(t, TypeSystemLog)
	var entry LogEntry
	if err := json.Unmarshal(env.Data, &entry); err != nil {
		t.Fatalf("解析 system/log 失败: %v", err)
	}
	if entry.Level != LogLevelError || entry.Scope != "task" ||
		entry.Message != "任务下行消息序列化失败，已跳过广播" {
		t.Fatalf("序列化失败日志异常: %+v", entry)
	}

	// nil broadcaster：直接静默返回。
	NewTaskController(nil, nil, nil, nil).broadcast(TypeTaskSnapshot, struct{}{})
	// logs 为 nil：序列化失败仅跳过，不 panic、不广播。
	noLogs := NewTaskController(nil, b, nil, nil)
	before := b.count()
	noLogs.broadcast(TypeTaskSnapshot, make(chan int))
	if b.count() != before {
		t.Fatalf("logs 为 nil 时不应广播，新增 %d 条", b.count()-before)
	}
}

// TestTaskControllerConcurrent 在 -race 下验证 Start/Stop/Snapshot 并发安全。
func TestTaskControllerConcurrent(t *testing.T) {
	b := newRecordingBroadcaster(4096)
	ctrl := NewTaskController(nil, b, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	fn := func(ctx context.Context, _ *task.Session) {
		select {
		case <-ctx.Done():
		case <-time.After(time.Millisecond):
		}
	}

	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(3)
		go func(i int) {
			defer wg.Done()
			ctrl.Start(ctx, fmt.Sprintf("task-%d", i), "official", nil, fn)
		}(i)
		go func() {
			defer wg.Done()
			ctrl.Stop(false)
		}()
		go func() {
			defer wg.Done()
			_, _ = ctrl.Snapshot()
		}()
	}
	wg.Wait()
	ctrl.Stop(false)
	cancel()
	waitManagerIdle(t, ctrl.manager)
}
