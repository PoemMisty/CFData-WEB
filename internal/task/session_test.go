package task

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// recordingObserver 记录 TaskEnded 与所有快照，便于断言。
type recordingObserver struct {
	mu      sync.Mutex
	ended   []Result
	snaps   []Snapshot
	endedCh chan Result
}

// newRecordingObserver 创建带缓冲结束通道的观察者。
func newRecordingObserver() *recordingObserver {
	return &recordingObserver{endedCh: make(chan Result, 64)}
}

// TaskEnded 记录结果并投递到通道。
func (o *recordingObserver) TaskEnded(r Result) {
	o.mu.Lock()
	o.ended = append(o.ended, r)
	o.mu.Unlock()
	o.endedCh <- r
}

// SnapshotUpdated 记录快照。
func (o *recordingObserver) SnapshotUpdated(s Snapshot) {
	o.mu.Lock()
	o.snaps = append(o.snaps, s)
	o.mu.Unlock()
}

// waitEnded 等待一次 TaskEnded，超时则失败。
func (o *recordingObserver) waitEnded(t *testing.T) Result {
	t.Helper()
	select {
	case r := <-o.endedCh:
		return r
	case <-time.After(3 * time.Second):
		t.Fatal("等待 TaskEnded 超时")
		return Result{}
	}
}

// snapshots 返回快照副本切片。
func (o *recordingObserver) snapshots() []Snapshot {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]Snapshot(nil), o.snaps...)
}

// observerFunc 用函数实现 Observer 回调。
type observerFunc struct {
	onEnded    func(Result)
	onSnapshot func(Snapshot)
}

// TaskEnded 调用 onEnded。
func (o observerFunc) TaskEnded(r Result) {
	if o.onEnded != nil {
		o.onEnded(r)
	}
}

// SnapshotUpdated 调用 onSnapshot。
func (o observerFunc) SnapshotUpdated(s Snapshot) {
	if o.onSnapshot != nil {
		o.onSnapshot(s)
	}
}

// TestStartComplete 验证正常完成、快照、释放运行态与可再次启动。
func TestStartComplete(t *testing.T) {
	o := newRecordingObserver()
	m := NewManager()
	s := NewSession(m, o)
	ran := make(chan struct{})
	if !s.Start(context.Background(), "扫描", "official", map[string]any{"a": 1}, func(context.Context) {
		close(ran)
	}) {
		t.Fatal("首次 Start 应成功")
	}
	<-ran
	res := o.waitEnded(t)
	if res.Outcome != OutcomeComplete || res.Err != nil {
		t.Fatalf("结果 = %+v, want Complete", res)
	}
	snap := s.Snapshot()
	if snap.Running {
		t.Fatal("结束后 Running 应为 false")
	}
	if snap.StartedAt.IsZero() || snap.UpdatedAt.IsZero() {
		t.Fatal("StartedAt/UpdatedAt 不应为零值")
	}
	if snap.Label != "扫描" || snap.Mode != "official" {
		t.Fatalf("Label/Mode = %q/%q", snap.Label, snap.Mode)
	}
	if snap.Params["a"] != 1 {
		t.Fatalf("Params = %+v", snap.Params)
	}
	if m.AnyRunning() {
		t.Fatal("结束后 AnyRunning 应为 false")
	}

	again := make(chan struct{})
	if !s.Start(context.Background(), "", "", nil, func(context.Context) { close(again) }) {
		t.Fatal("结束后应可再次 Start")
	}
	<-again
	if r := o.waitEnded(t); r.Outcome != OutcomeComplete {
		t.Fatalf("第二次结果 = %+v", r)
	}
}

// TestSingleTaskArbitration 验证全局单任务：第二个 Start 失败、Run 返回 ErrBusy。
func TestSingleTaskArbitration(t *testing.T) {
	o1 := newRecordingObserver()
	m := NewManager()
	s1 := NewSession(m, o1)
	s2 := NewSession(m, newRecordingObserver())

	started := make(chan struct{})
	block := make(chan struct{})
	if !s1.Start(context.Background(), "", "", nil, func(context.Context) {
		close(started)
		<-block
	}) {
		t.Fatal("首个 Start 应成功")
	}
	<-started

	if s2.Start(context.Background(), "", "", nil, func(context.Context) {}) {
		t.Fatal("已有任务时第二个 Start 应失败")
	}
	res, err := s2.Run(context.Background(), func(context.Context) {})
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("Run busy 错误 = %v, want ErrBusy", err)
	}
	if res.Outcome != OutcomeComplete || res.Err != nil {
		t.Fatalf("busy 结果应为零值, got %+v", res)
	}

	close(block)
	if r := o1.waitEnded(t); r.Outcome != OutcomeComplete {
		t.Fatalf("首个任务结果 = %+v", r)
	}

	done := make(chan struct{})
	if !s2.Start(context.Background(), "", "", nil, func(context.Context) { close(done) }) {
		t.Fatal("释放后应可启动")
	}
	<-done
}

// TestStop 验证主动停止（非后台）返回 Stopped 且不改“正在停止”。
func TestStop(t *testing.T) {
	o := newRecordingObserver()
	s := NewSession(NewManager(), o)
	started := make(chan struct{})
	if !s.Start(context.Background(), "", "", nil, func(ctx context.Context) {
		close(started)
		<-ctx.Done()
	}) {
		t.Fatal("Start 失败")
	}
	<-started
	if !s.Stop() {
		t.Fatal("Stop 应返回 true")
	}
	if r := o.waitEnded(t); r.Outcome != OutcomeStopped || r.Err != nil {
		t.Fatalf("结果 = %+v, want Stopped", r)
	}
	for _, snap := range o.snapshots() {
		if snap.Phase == "正在停止" {
			t.Fatal("非后台任务不应置“正在停止”")
		}
	}
}

// TestStopBackground 验证后台停止会把快照置“正在停止”并恢复后台指针为空。
func TestStopBackground(t *testing.T) {
	o := newRecordingObserver()
	m := NewManager()
	s := NewSession(m, o)
	started := make(chan struct{})
	if !s.Start(context.Background(), "", "", nil, func(ctx context.Context) {
		close(started)
		<-ctx.Done()
	}) {
		t.Fatal("Start 失败")
	}
	<-started
	if !s.EnableBackground() {
		t.Fatal("EnableBackground 应成功")
	}
	if !s.Stop() {
		t.Fatal("Stop 应返回 true")
	}
	if r := o.waitEnded(t); r.Outcome != OutcomeStopped {
		t.Fatalf("结果 = %+v, want Stopped", r)
	}
	found := false
	for _, snap := range o.snapshots() {
		if snap.Phase == "正在停止" && snap.Message == "已发送停止信号，正在整理当前可用结果" {
			found = true
		}
	}
	if !found {
		t.Fatal("后台停止应通知“正在停止”快照")
	}
	if got := m.CurrentBackground(); got != nil {
		t.Fatalf("结束后 CurrentBackground = %v, want nil", got)
	}
}

// TestCancelSilently 验证静默取消返回 Stopped 且不改快照阶段。
func TestCancelSilently(t *testing.T) {
	o := newRecordingObserver()
	s := NewSession(NewManager(), o)
	started := make(chan struct{})
	if !s.Start(context.Background(), "", "", nil, func(ctx context.Context) {
		close(started)
		<-ctx.Done()
	}) {
		t.Fatal("Start 失败")
	}
	<-started
	if !s.EnableBackground() {
		t.Fatal("EnableBackground 应成功")
	}
	if !s.CancelSilently() {
		t.Fatal("CancelSilently 应返回 true")
	}
	if r := o.waitEnded(t); r.Outcome != OutcomeStopped {
		t.Fatalf("结果 = %+v, want Stopped", r)
	}
	for _, snap := range o.snapshots() {
		if snap.Phase == "正在停止" {
			t.Fatal("静默取消不应置“正在停止”")
		}
	}
}

// TestPanicRecovered 验证 panic 被恢复为 OutcomePanic 且可继续启动。
func TestPanicRecovered(t *testing.T) {
	o := newRecordingObserver()
	m := NewManager()
	s := NewSession(m, o)
	if !s.Start(context.Background(), "", "", nil, func(context.Context) {
		panic("boom")
	}) {
		t.Fatal("Start 失败")
	}
	res := o.waitEnded(t)
	if res.Outcome != OutcomePanic || res.Err == nil {
		t.Fatalf("结果 = %+v, want Panic 且 Err 非 nil", res)
	}
	if !strings.Contains(res.Err.Error(), "boom") {
		t.Fatalf("Err = %v, want 含 boom", res.Err)
	}
	if m.AnyRunning() {
		t.Fatal("panic 后应释放运行态")
	}

	done := make(chan struct{})
	if !s.Start(context.Background(), "", "", nil, func(context.Context) { close(done) }) {
		t.Fatal("panic 后应可再次 Start")
	}
	<-done
	if r := o.waitEnded(t); r.Outcome != OutcomeComplete {
		t.Fatalf("后续任务结果 = %+v", r)
	}
}

// TestParentCancel 验证父 ctx 取消归类为 Stopped。
func TestParentCancel(t *testing.T) {
	o := newRecordingObserver()
	s := NewSession(NewManager(), o)
	parent, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})
	if !s.Start(parent, "", "", nil, func(ctx context.Context) {
		close(started)
		<-ctx.Done()
	}) {
		t.Fatal("Start 失败")
	}
	<-started
	cancel()
	if r := o.waitEnded(t); r.Outcome != OutcomeStopped {
		t.Fatalf("结果 = %+v, want Stopped", r)
	}
}

// TestBackground 验证后台标记、断连策略与 Manager 登记。
func TestBackground(t *testing.T) {
	o := newRecordingObserver()
	m := NewManager()
	s := NewSession(m, o)
	started := make(chan struct{})
	if !s.Start(context.Background(), "", "", nil, func(ctx context.Context) {
		close(started)
		<-ctx.Done()
	}) {
		t.Fatal("Start 失败")
	}
	<-started
	if !s.ShouldCancelOnDisconnect() {
		t.Fatal("非后台运行中应取消断连任务")
	}
	if !s.EnableBackground() {
		t.Fatal("EnableBackground 应成功")
	}
	if s.ShouldCancelOnDisconnect() {
		t.Fatal("后台任务断连不应取消")
	}
	if got := m.CurrentBackground(); got != s {
		t.Fatalf("CurrentBackground = %v, want session", got)
	}
	if !s.Stop() {
		t.Fatal("Stop 应返回 true")
	}
	if r := o.waitEnded(t); r.Outcome != OutcomeStopped {
		t.Fatalf("结果 = %+v", r)
	}
	if got := m.CurrentBackground(); got != nil {
		t.Fatalf("结束后 CurrentBackground = %v, want nil", got)
	}
	if !s.EnableBackground() {
		// 已结束不应能再次标记后台。
	} else {
		t.Fatal("结束后 EnableBackground 应返回 false")
	}
}

// TestSnapshotUpdateProgress 验证进度、UpdatedAt、Observer 与 Params 深拷贝。
func TestSnapshotUpdateProgress(t *testing.T) {
	o := newRecordingObserver()
	s := NewSession(NewManager(), o)
	params := map[string]any{
		"min":    1.0,
		"nested": map[string]any{"k": "v"},
		"list":   []any{"a"},
	}
	started := make(chan struct{})
	if !s.Start(context.Background(), "L", "M", params, func(ctx context.Context) {
		close(started)
		<-ctx.Done()
	}) {
		t.Fatal("Start 失败")
	}
	<-started

	// 外部修改原始 params 不应影响已保存快照。
	params["min"] = 2.0
	params["nested"].(map[string]any)["k"] = "changed"
	params["list"].([]any)[0] = "changed"
	snap := s.Snapshot()
	if snap.Params["min"] != 1.0 {
		t.Fatalf("Params.min = %v, want 1", snap.Params["min"])
	}
	if snap.Params["nested"].(map[string]any)["k"] != "v" {
		t.Fatal("嵌套 map 未深拷贝")
	}
	if snap.Params["list"].([]any)[0] != "a" {
		t.Fatal("切片未深拷贝")
	}
	if snap.Label != "L" || snap.Mode != "M" {
		t.Fatalf("Label/Mode = %q/%q", snap.Label, snap.Mode)
	}

	before := snap.UpdatedAt
	s.SetProgress("扫描中", "进行中", 5, 10)
	after := s.Snapshot()
	if after.Phase != "扫描中" || after.Message != "进行中" ||
		after.Current != 5 || after.Total != 10 || after.Percent != 50 {
		t.Fatalf("SetProgress 快照 = %+v", after)
	}
	if after.UpdatedAt.Before(before) {
		t.Fatal("UpdatedAt 应前进")
	}

	s.Update(func(sn *Snapshot) {
		sn.ResultCount = 7
		sn.DCInfo = "HKG"
	})
	upd := s.Snapshot()
	if upd.ResultCount != 7 || upd.DCInfo != "HKG" {
		t.Fatalf("Update 后快照 = %+v", upd)
	}

	found := false
	for _, x := range o.snapshots() {
		if x.ResultCount == 7 && x.DCInfo == "HKG" {
			found = true
		}
	}
	if !found {
		t.Fatal("Observer 未收到 Update 快照")
	}

	// Snapshot 返回副本：修改返回值不影响内部状态。
	upd.Params["min"] = 99.0
	if s.Snapshot().Params["min"] != 1.0 {
		t.Fatal("Snapshot 未返回深拷贝")
	}

	if !s.CancelSilently() {
		t.Fatal("CancelSilently 应返回 true")
	}
	o.waitEnded(t)
}

// TestObserverNotHoldingLock 验证 Observer 回调内调用 Snapshot 不会死锁。
func TestObserverNotHoldingLock(t *testing.T) {
	var sess *Session
	called := make(chan struct{}, 1)
	ended := make(chan Result, 1)
	obs := observerFunc{
		onEnded: func(r Result) { ended <- r },
		onSnapshot: func(Snapshot) {
			_ = sess.Snapshot()
			select {
			case called <- struct{}{}:
			default:
			}
		},
	}
	sess = NewSession(NewManager(), obs)
	go func() {
		sess.Start(context.Background(), "", "", nil, func(context.Context) {})
	}()
	select {
	case <-called:
	case <-time.After(3 * time.Second):
		t.Fatal("Observer 回调可能在持锁时调用 Snapshot，导致死锁")
	}
	select {
	case <-ended:
	case <-time.After(3 * time.Second):
		t.Fatal("等待任务结束超时")
	}
}

// TestRunSync 验证 Run 的同步完成、同步 panic 与 TaskEnded 回调。
func TestRunSync(t *testing.T) {
	o := newRecordingObserver()
	s := NewSession(NewManager(), o)
	res, err := s.Run(context.Background(), func(context.Context) {})
	if err != nil || res.Outcome != OutcomeComplete {
		t.Fatalf("Run 完成 = %+v err=%v", res, err)
	}
	if r := o.waitEnded(t); r.Outcome != OutcomeComplete {
		t.Fatalf("TaskEnded = %+v", r)
	}

	res, err = s.Run(context.Background(), func(context.Context) { panic("run-boom") })
	if err != nil {
		t.Fatalf("Run panic 的 error 应为 nil, got %v", err)
	}
	if res.Outcome != OutcomePanic || res.Err == nil {
		t.Fatalf("Run panic = %+v", res)
	}
	if r := o.waitEnded(t); r.Outcome != OutcomePanic {
		t.Fatalf("TaskEnded = %+v", r)
	}
}

// TestConcurrentStart 验证并发 Start 每轮恰好一个成功，结束后可再一轮。
func TestConcurrentStart(t *testing.T) {
	o := newRecordingObserver()
	m := NewManager()
	s := NewSession(m, o)
	for round := 0; round < 2; round++ {
		var wg sync.WaitGroup
		var success atomic.Int32
		block := make(chan struct{})
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if s.Start(context.Background(), "", "", nil, func(context.Context) { <-block }) {
					success.Add(1)
				}
			}()
		}
		wg.Wait()
		if got := success.Load(); got != 1 {
			t.Fatalf("第 %d 轮成功 Start 数 = %d, want 1", round, got)
		}
		close(block)
		if r := o.waitEnded(t); r.Outcome != OutcomeComplete {
			t.Fatalf("第 %d 轮结果 = %+v", round, r)
		}
		if m.AnyRunning() {
			t.Fatalf("第 %d 轮结束后仍在运行", round)
		}
	}
}
