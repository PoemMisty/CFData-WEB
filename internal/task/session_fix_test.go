package task

import (
	"context"
	"reflect"
	"testing"
	"time"
)

// TestUpdatePanicReleasesLock 验证 Update 的 fn panic 后锁已释放、panic 仍向上传播。
func TestUpdatePanicReleasesLock(t *testing.T) {
	s := NewSession(NewManager(), nil)
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("Update 应把 fn 的 panic 向上传播")
			}
		}()
		s.Update(func(*Snapshot) { panic("update-boom") })
	}()

	// 若锁泄漏，下面的 Snapshot 会永久阻塞；用超时断言。
	done := make(chan Snapshot, 1)
	go func() { done <- s.Snapshot() }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Update panic 后锁未释放，Snapshot 阻塞")
	}
}

// TestEnableBackgroundAfterEnd 验证任务结束后 EnableBackground 返回 false 且不再推送 Running=true。
func TestEnableBackgroundAfterEnd(t *testing.T) {
	o := newRecordingObserver()
	m := NewManager()
	s := NewSession(m, o)
	if !s.Start(context.Background(), "", "", nil, func(context.Context) {}) {
		t.Fatal("Start 失败")
	}
	o.waitEnded(t)

	before := len(o.snapshots())
	if s.EnableBackground() {
		t.Fatal("任务结束后 EnableBackground 应返回 false")
	}
	for _, snap := range o.snapshots()[before:] {
		if snap.Running {
			t.Fatal("任务结束后不应再推送 Running=true 快照")
		}
	}
	if m.CurrentBackground() != nil {
		t.Fatalf("结束后 CurrentBackground = %v, want nil", m.CurrentBackground())
	}
}

// TestEnableBackgroundFinalSnapshotFalse 验证 EnableBackground 与结束紧邻时最后快照为 Running:false。
//
// 说明：本用例是顺序回归守卫（先 EnableBackground 返回、再结束任务），不用于判别
// “读快照→回调”的极窄乱序——该窗口在锁外通知约束下无法确定性构造，权威状态以
// Snapshot()/CurrentBackground() 为准（见 doc.go 与 Session.EnableBackground 注释）。
func TestEnableBackgroundFinalSnapshotFalse(t *testing.T) {
	o := newRecordingObserver()
	m := NewManager()
	s := NewSession(m, o)
	started := make(chan struct{})
	release := make(chan struct{})
	if !s.Start(context.Background(), "", "", nil, func(context.Context) {
		close(started)
		<-release
	}) {
		t.Fatal("Start 失败")
	}
	<-started
	if !s.EnableBackground() {
		t.Fatal("运行中 EnableBackground 应成功")
	}
	if m.CurrentBackground() != s {
		t.Fatalf("CurrentBackground = %v, want session", m.CurrentBackground())
	}
	close(release)
	if r := o.waitEnded(t); r.Outcome != OutcomeComplete {
		t.Fatalf("结果 = %+v", r)
	}

	snaps := o.snapshots()
	if len(snaps) == 0 {
		t.Fatal("未收到任何快照")
	}
	if last := snaps[len(snaps)-1]; last.Running {
		t.Fatalf("最后一条快照 Running=true, want false: %+v", last)
	}
	if m.CurrentBackground() != nil {
		t.Fatalf("结束后 CurrentBackground = %v, want nil", m.CurrentBackground())
	}
}

// TestSnapshotUpdatedPanicIsolated 验证 SnapshotUpdated panic 被隔离且任务可再次启动。
func TestSnapshotUpdatedPanicIsolated(t *testing.T) {
	ended := make(chan Result, 4)
	obs := observerFunc{
		onSnapshot: func(Snapshot) { panic("snapshot-updated-boom") },
		onEnded:    func(r Result) { ended <- r },
	}
	s := NewSession(NewManager(), obs)

	if !s.Start(context.Background(), "", "", nil, func(context.Context) {}) {
		t.Fatal("Start 失败")
	}
	select {
	case r := <-ended:
		if r.Outcome != OutcomeComplete {
			t.Fatalf("结果 = %+v", r)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("SnapshotUpdated panic 后任务未正常结束")
	}

	if !s.Start(context.Background(), "", "", nil, func(context.Context) {}) {
		t.Fatal("panic 隔离后应可再次 Start")
	}
	select {
	case r := <-ended:
		if r.Outcome != OutcomeComplete {
			t.Fatalf("第二次结果 = %+v", r)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("第二次任务未结束")
	}
}

// TestTaskEndedPanicIsolated 验证 TaskEnded panic 被隔离且任务可再次启动。
func TestTaskEndedPanicIsolated(t *testing.T) {
	ended := make(chan struct{}, 4)
	obs := observerFunc{
		onEnded: func(Result) {
			ended <- struct{}{}
			panic("task-ended-boom")
		},
	}
	s := NewSession(NewManager(), obs)

	if !s.Start(context.Background(), "", "", nil, func(context.Context) {}) {
		t.Fatal("Start 失败")
	}
	select {
	case <-ended:
	case <-time.After(3 * time.Second):
		t.Fatal("TaskEnded 未被调用")
	}
	if !s.Start(context.Background(), "", "", nil, func(context.Context) {}) {
		t.Fatal("panic 隔离后应可再次 Start")
	}
	select {
	case <-ended:
	case <-time.After(3 * time.Second):
		t.Fatal("第二次 TaskEnded 未被调用")
	}
	if s.Running() {
		t.Fatal("结束后 Running 应为 false")
	}
}

// TestCloneValueDeepCopyReferences 验证 map/slice/pointer/array 深拷贝不共享底层。
func TestCloneValueDeepCopyReferences(t *testing.T) {
	num := 5
	origArr := [1][]int{{1, 2}}
	params := map[string]any{
		"ms":   map[string]string{"k": "v"},
		"ints": []int{1, 2},
		"maps": []map[string]any{{"x": 1}},
		"ptr":  &num,
		"arr":  origArr,
	}
	cloned := cloneParams(params)

	params["ms"].(map[string]string)["k"] = "changed"
	params["ints"].([]int)[0] = 99
	params["maps"].([]map[string]any)[0]["x"] = 99
	num = 77
	origArr[0][0] = 99

	if cloned["ms"].(map[string]string)["k"] != "v" {
		t.Fatal("map[string]string 未深拷贝")
	}
	if cloned["ints"].([]int)[0] != 1 {
		t.Fatal("[]int 未深拷贝")
	}
	if cloned["maps"].([]map[string]any)[0]["x"] != 1 {
		t.Fatal("[]map[string]any 未深拷贝")
	}
	if got := cloned["ptr"].(*int); *got != 5 {
		t.Fatalf("*int 未深拷贝: %d", *got)
	}
	if cloned["arr"].([1][]int)[0][0] != 1 {
		t.Fatal("array 内 slice 未深拷贝")
	}
}

// TestNilObserverNoops 验证 obs 为 nil 时 Update/SetProgress/Run 正常且不通知。
func TestNilObserverNoops(t *testing.T) {
	s := NewSession(NewManager(), nil)
	s.SetProgress("p", "m", 1, 2)
	s.Update(func(sn *Snapshot) { sn.ResultCount = 3 })
	if got := s.Snapshot().ResultCount; got != 3 {
		t.Fatalf("ResultCount = %d, want 3", got)
	}
	res, err := s.Run(context.Background(), func(context.Context) {})
	if err != nil || res.Outcome != OutcomeComplete {
		t.Fatalf("Run = %+v err=%v", res, err)
	}
}

// mirrorStruct 用于覆盖 reflect 结构体/指针/映射/接口/空值分支。
type mirrorStruct struct {
	X      int
	S      []int
	P      *int
	M      map[string]int
	I      any
	J      any
	hidden []int
}

// TestCloneReflectBranches 覆盖无效值、nil 接口/指针/映射/切片与结构体深拷贝。
func TestCloneReflectBranches(t *testing.T) {
	if cloneValue(nil) != nil {
		t.Fatal("cloneValue(nil) 应返回 nil")
	}
	if v := cloneReflect(reflect.Value{}); v.IsValid() {
		t.Fatal("cloneReflect(零值) 应返回无效值")
	}

	num := 3
	st := mirrorStruct{
		X:      1,
		S:      []int{1},
		P:      &num,
		M:      map[string]int{"a": 1},
		I:      "x",
		J:      nil,
		hidden: []int{9},
	}
	params := map[string]any{
		"st":       st,
		"nilptr":   (*int)(nil),
		"nilmap":   map[string]int(nil),
		"nilslice": []int(nil),
	}
	cloned := cloneParams(params)

	num = 99
	st.X = 99
	st.S[0] = 99
	st.M["a"] = 99

	cs := cloned["st"].(mirrorStruct)
	if cs.X != 1 || cs.S[0] != 1 || cs.M["a"] != 1 || *cs.P != 3 || cs.I != "x" || cs.J != nil {
		t.Fatalf("结构体深拷贝不完整: %+v", cs)
	}
	if cloned["nilptr"].(*int) != nil {
		t.Fatal("nil 指针应保持 nil")
	}
	if cloned["nilmap"].(map[string]int) != nil {
		t.Fatal("nil map 应保持 nil")
	}
	if cloned["nilslice"].([]int) != nil {
		t.Fatal("nil slice 应保持 nil")
	}
}
