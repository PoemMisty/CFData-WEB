package task

import (
	"context"
	"errors"
	"testing"
)

// TestOutcomeString 覆盖全部 Outcome 文本。
func TestOutcomeString(t *testing.T) {
	cases := map[Outcome]string{
		OutcomeComplete: "complete",
		OutcomeStopped:  "stopped",
		OutcomePanic:    "panic",
		Outcome(99):     "unknown",
	}
	for o, want := range cases {
		if got := o.String(); got != want {
			t.Fatalf("Outcome(%d).String() = %q, want %q", o, got, want)
		}
	}
}

// TestPanicToError 覆盖 nil、error 与普通值三类 panic 值。
func TestPanicToError(t *testing.T) {
	if err := panicToError(nil); err != nil {
		t.Fatalf("panicToError(nil) = %v, want nil", err)
	}
	sentinel := errors.New("sentinel")
	if got := panicToError(sentinel); got != sentinel {
		t.Fatalf("panicToError(error) = %v, want sentinel", got)
	}
	if got := panicToError("boom"); got == nil || got.Error() != "boom" {
		t.Fatalf("panicToError(string) = %v", got)
	}
}

// TestNewSessionNilManager 验证传 nil manager 时自动创建。
func TestNewSessionNilManager(t *testing.T) {
	s := NewSession(nil, nil)
	if s.manager == nil {
		t.Fatal("NewSession(nil) 应创建默认 Manager")
	}
}

// TestNilContexts 验证 Start/Run 接受 nil ctx 时回退到 Background。
func TestNilContexts(t *testing.T) {
	o := newRecordingObserver()
	s := NewSession(NewManager(), o)
	if !s.Start(nil, "", "", nil, func(context.Context) {}) {
		t.Fatal("Start(nil ctx) 应成功")
	}
	if r := o.waitEnded(t); r.Outcome != OutcomeComplete {
		t.Fatalf("Start(nil ctx) 结果 = %+v", r)
	}
	if s.Running() {
		t.Fatal("Start 结束后 Running 应为 false")
	}

	res, err := s.Run(nil, func(context.Context) {})
	if err != nil || res.Outcome != OutcomeComplete {
		t.Fatalf("Run(nil ctx) = %+v err=%v", res, err)
	}
	if r := o.waitEnded(t); r.Outcome != OutcomeComplete {
		t.Fatalf("Run(nil ctx) TaskEnded = %+v", r)
	}
}

// TestIdleStopAndCancel 验证无运行任务时 Stop/CancelSilently 返回 false。
func TestIdleStopAndCancel(t *testing.T) {
	s := NewSession(NewManager(), nil)
	if s.Stop() {
		t.Fatal("空闲 Stop 应返回 false")
	}
	if s.CancelSilently() {
		t.Fatal("空闲 CancelSilently 应返回 false")
	}
	if s.Running() {
		t.Fatal("空闲 Running 应为 false")
	}
	if s.EnableBackground() {
		t.Fatal("空闲 EnableBackground 应返回 false")
	}
}

// TestRunningDuringTask 验证运行中 Running 为 true、结束后为 false。
func TestRunningDuringTask(t *testing.T) {
	o := newRecordingObserver()
	s := NewSession(NewManager(), o)
	started := make(chan struct{})
	block := make(chan struct{})
	if !s.Start(context.Background(), "", "", nil, func(context.Context) {
		close(started)
		<-block
	}) {
		t.Fatal("Start 失败")
	}
	<-started
	if !s.Running() {
		t.Fatal("运行中 Running 应为 true")
	}
	close(block)
	o.waitEnded(t)
	if s.Running() {
		t.Fatal("结束后 Running 应为 false")
	}
}

// TestCurrentBackgroundNotMarked 验证指针存在但未标记后台时返回 nil。
func TestCurrentBackgroundNotMarked(t *testing.T) {
	m := NewManager()
	s := NewSession(m, nil)
	m.setBackground(s)
	if got := m.CurrentBackground(); got != nil {
		t.Fatalf("未标记后台时应返回 nil, got %v", got)
	}
}

// TestBeginAlreadyRunning 验证 manager 有额度但本会话已运行时兜底释放名额。
func TestBeginAlreadyRunning(t *testing.T) {
	m := NewManager()
	s := NewSession(m, nil)
	s.running = true
	if s.begin(func() {}, "", "", nil) {
		t.Fatal("本会话已运行时 begin 应失败")
	}
	s.running = false
	if m.AnyRunning() {
		t.Fatal("begin 失败后应释放已占用的名额")
	}
}

// TestCloneParamsKinds 验证 []string 与标量参数的深拷贝路径。
func TestCloneParamsKinds(t *testing.T) {
	params := map[string]any{
		"scalar": "x",
		"list":   []string{"a", "b"},
	}
	got := cloneParams(params)
	if got["scalar"] != "x" {
		t.Fatalf("标量 = %v", got["scalar"])
	}
	got["list"].([]string)[0] = "changed"
	if params["list"].([]string)[0] != "a" {
		t.Fatal("[]string 未深拷贝")
	}
	if cloneParams(nil) != nil {
		t.Fatal("cloneParams(nil) 应返回 nil")
	}
}
