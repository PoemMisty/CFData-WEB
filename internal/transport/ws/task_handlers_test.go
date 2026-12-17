package ws

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/task"
)

// registerTaskForTest 注册 task 处理器并返回注册表；失败即终止测试。
func registerTaskForTest(t *testing.T, ctrl *TaskController, logf func(string, ...any)) *Registry {
	t.Helper()
	reg := NewRegistry()
	if err := RegisterTaskHandlers(reg, ctrl, logf); err != nil {
		t.Fatalf("注册 task 处理器失败: %v", err)
	}
	return reg
}

// TestTaskQueryHandlerWS 通过真实 WS 握手验证有任务时回显 id 并返回快照。
func TestTaskQueryHandlerWS(t *testing.T) {
	ctrl := NewTaskController(nil, nil, nil, nil)
	if !ctrl.Start(context.Background(), "查询任务", "official", nil, func(ctx context.Context, _ *task.Session) { <-ctx.Done() }) {
		t.Fatal("Start 应成功")
	}
	t.Cleanup(func() {
		ctrl.Stop(true)
		waitManagerIdle(t, ctrl.manager)
	})
	ts, _ := startServer(t, Options{Registry: registerTaskForTest(t, ctrl, nil)})
	conn := dialWS(t, ts)

	writeRaw(t, conn, `{"v":2,"type":"task/query","id":"q-1"}`)
	env := readEnvelope(t, conn)
	if env.Type != TypeTaskSnapshot {
		t.Fatalf("type = %q，期望 %q", env.Type, TypeTaskSnapshot)
	}
	if env.ID != "q-1" {
		t.Fatalf("id = %q，期望回显 q-1", env.ID)
	}
	var payload taskSnapshotPayload
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析 task/snapshot 失败: %v", err)
	}
	if !payload.Snapshot.Running || payload.Snapshot.Label != "查询任务" {
		t.Fatalf("快照内容异常: %+v", payload.Snapshot)
	}
}

// TestTaskQueryIdleNoDownlink 验证无运行任务时 task/query 不发送任何下行。
func TestTaskQueryIdleNoDownlink(t *testing.T) {
	ctrl := NewTaskController(nil, nil, nil, nil)
	ts, _ := startServer(t, Options{Registry: registerTaskForTest(t, ctrl, nil)})
	conn := dialWS(t, ts)

	writeRaw(t, conn, `{"v":2,"type":"task/query","id":"q-idle"}`)
	readCtx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, _, err := conn.Read(readCtx)
	if err == nil {
		t.Fatal("空闲 query 不应收到下行")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("读取错误 = %v，期望读取超时（说明确实无下行）", err)
	}
}

// TestTaskQuerySendFailureLogged 验证任务/snapshot 发送失败只记录日志、不返回错误。
func TestTaskQuerySendFailureLogged(t *testing.T) {
	logf, logs := newLogSink(8)
	ctrl := NewTaskController(nil, nil, nil, nil)
	if !ctrl.Start(context.Background(), "发送失败", "official", nil, func(ctx context.Context, _ *task.Session) { <-ctx.Done() }) {
		t.Fatal("Start 应成功")
	}
	t.Cleanup(func() {
		ctrl.Stop(true)
		waitManagerIdle(t, ctrl.manager)
	})
	_, _, client := captureSingleClient(t, Options{})
	client.closeNow()

	if err := handleTaskQuery(context.Background(), client, Envelope{ID: "q-fail"}, ctrl, logf); err != nil {
		t.Fatalf("发送失败不应返回错误: %v", err)
	}
	line := readLogLine(t, logs, "task/snapshot 发送失败")
	if !strings.Contains(line, TypeTaskSnapshot) || !strings.Contains(line, "发送失败") {
		t.Fatalf("发送失败日志缺少标记: %q", line)
	}
}

// TestTaskQueryMarshalFailureLogged 验证不可序列化快照只记录日志且不发送。
func TestTaskQueryMarshalFailureLogged(t *testing.T) {
	logf, logs := newLogSink(8)
	ctrl := NewTaskController(nil, nil, nil, nil)
	if !ctrl.Start(context.Background(), "坏参数", "official", map[string]any{"bad": make(chan int)}, func(ctx context.Context, _ *task.Session) { <-ctx.Done() }) {
		t.Fatal("Start 应成功")
	}
	t.Cleanup(func() {
		ctrl.Stop(true)
		waitManagerIdle(t, ctrl.manager)
	})

	if err := handleTaskQuery(context.Background(), nil, Envelope{ID: "q-bad"}, ctrl, logf); err != nil {
		t.Fatalf("序列化失败不应返回错误: %v", err)
	}
	line := readLogLine(t, logs, "task/query 序列化失败")
	if !strings.Contains(line, TypeTaskQuery) || !strings.Contains(line, "失败") {
		t.Fatalf("序列化失败日志缺少标记: %q", line)
	}
}

// taskStopCase 描述 task/stop 负载用例的期望。
type taskStopCase struct {
	// name 是用例名（同时作为任务标签）。
	name string
	// data 是原始 data 负载；空串表示信封无 data。
	data string
	// wantSilent 表示期望按 silent=true 静默停止。
	wantSilent bool
	// wantErrLog 表示期望记录负载解析失败日志。
	wantErrLog bool
}

// TestTaskStopHandlerSemantics 验证缺失/空/null/silent 真假/非法负载的停止行为。
func TestTaskStopHandlerSemantics(t *testing.T) {
	cases := []taskStopCase{
		{name: "缺失 data", data: ""},
		{name: "空对象", data: `{}`},
		{name: "null", data: `null`},
		{name: "silent false", data: `{"silent":false}`},
		{name: "silent true", data: `{"silent":true}`, wantSilent: true},
		{name: "silent null", data: `{"silent":null}`},
		{name: "silent 非 bool", data: `{"silent":1}`, wantErrLog: true},
		{name: "负载非对象", data: `123`, wantErrLog: true},
		{name: "坏 JSON", data: `{bad`, wantErrLog: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { runTaskStopCase(t, tc) })
	}
}

// runTaskStopCase 执行单个 task/stop 负载用例并断言停止/日志行为。
func runTaskStopCase(t *testing.T, tc taskStopCase) {
	t.Helper()
	b := newRecordingBroadcaster(64)
	logf, logs := newLogSink(8)
	ctrl := NewTaskController(nil, b, NewLogHub(b, nil), nil)
	if !ctrl.Start(context.Background(), tc.name, "official", nil, func(ctx context.Context, _ *task.Session) { <-ctx.Done() }) {
		t.Fatal("Start 应成功")
	}

	env := Envelope{ID: "stop-1"}
	if tc.data != "" {
		env.Data = json.RawMessage(tc.data)
	}
	if err := handleTaskStop(context.Background(), nil, env, ctrl, logf); err != nil {
		t.Fatalf("task/stop 不应返回错误: %v", err)
	}

	if tc.wantErrLog {
		line := readLogLine(t, logs, "task/stop 失败日志")
		if !strings.Contains(line, TypeTaskStop) || !strings.Contains(line, "失败") {
			t.Fatalf("非法负载日志缺少标记: %q", line)
		}
	} else {
		select {
		case line := <-logs:
			t.Fatalf("合法负载不应写失败日志: %q", line)
		default:
		}
	}

	if tc.wantSilent {
		assertTaskEndedWithoutLog(t, b, ctrl)
		return
	}
	envs := b.waitTypes(t, TypeSystemLog, TypeTaskEnded)
	var entry LogEntry
	if err := json.Unmarshal(envs[TypeSystemLog].Data, &entry); err != nil {
		t.Fatalf("解析 system/log 失败: %v", err)
	}
	if entry.Message != "已发送强制终止信号，正在清理当前任务..." {
		t.Fatalf("停止日志文案异常: %q", entry.Message)
	}
	ended := decodeEndedEnvelope(t, envs[TypeTaskEnded])
	if ended.Outcome != "stopped" {
		t.Fatalf("outcome = %q，期望 stopped", ended.Outcome)
	}
	waitManagerIdle(t, ctrl.manager)
}

// assertTaskEndedWithoutLog 等待 task/ended 并断言期间没有 system/log。
//
// 基于 envs 记录等待与检查，避免通道写满丢弃导致误判或超时。
func assertTaskEndedWithoutLog(t *testing.T, b *recordingBroadcaster, ctrl *TaskController) {
	t.Helper()
	b.waitType(t, TypeTaskEnded)
	if logs := envelopesOfType(b, TypeSystemLog); len(logs) != 0 {
		t.Fatalf("silent 停止不应输出 system/log: %+v", logs[0])
	}
	waitManagerIdle(t, ctrl.manager)
}

// TestTaskStopNoRunningTask 验证无任务时 task/stop 静默成功且无日志/广播。
func TestTaskStopNoRunningTask(t *testing.T) {
	b := newRecordingBroadcaster(4)
	logf, logs := newLogSink(4)
	ctrl := NewTaskController(nil, b, NewLogHub(b, nil), nil)
	if err := handleTaskStop(context.Background(), nil, Envelope{ID: "stop-none"}, ctrl, logf); err != nil {
		t.Fatalf("无任务 task/stop 不应返回错误: %v", err)
	}
	if b.count() != 0 {
		t.Fatalf("无任务不应广播，实际 %d 条", b.count())
	}
	select {
	case line := <-logs:
		t.Fatalf("无任务不应输出日志: %q", line)
	default:
	}
}

// TestTaskHandlersNilLogfDispatch 经注册表分发 task/stop 与 task/query，覆盖
// nil logf 的静默分支（非法负载仍按 silent=false 执行）。
func TestTaskHandlersNilLogfDispatch(t *testing.T) {
	ctrl := NewTaskController(nil, nil, nil, nil)
	reg := registerTaskForTest(t, ctrl, nil)

	if err := reg.Dispatch(context.Background(), nil, Envelope{
		Type: TypeTaskStop,
		Data: json.RawMessage(`{"silent":1}`),
	}); err != nil {
		t.Fatalf("task/stop 分发不应返回错误: %v", err)
	}
	if err := reg.Dispatch(context.Background(), nil, Envelope{Type: TypeTaskQuery}); err != nil {
		t.Fatalf("task/query 分发不应返回错误: %v", err)
	}
	// 直接覆盖 logTaskError 的 nil logf 早返回。
	logTaskError(nil, TypeTaskStop, "id", errors.New("boom"))
}

// TestRegisterTaskHandlersValidation 验证 nil 参数与重复注册返回错误。
func TestRegisterTaskHandlersValidation(t *testing.T) {
	ctrl := NewTaskController(nil, nil, nil, nil)
	if err := RegisterTaskHandlers(nil, ctrl, nil); err == nil {
		t.Fatal("nil 注册表应报错")
	}
	if err := RegisterTaskHandlers(NewRegistry(), nil, nil); err == nil {
		t.Fatal("nil 控制器应报错")
	}

	reg := NewRegistry()
	if err := RegisterTaskHandlers(reg, ctrl, nil); err != nil {
		t.Fatalf("首次注册失败: %v", err)
	}
	if err := RegisterTaskHandlers(reg, ctrl, nil); err == nil {
		t.Fatal("重复注册应报错")
	}
}
