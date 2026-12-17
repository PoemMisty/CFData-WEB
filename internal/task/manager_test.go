package task

import "testing"

// TestManagerAcquireRelease 验证全局单任务名额的占用与释放。
func TestManagerAcquireRelease(t *testing.T) {
	m := NewManager()
	if m.AnyRunning() {
		t.Fatal("新 Manager 不应有运行任务")
	}
	if !m.acquire() {
		t.Fatal("首次 acquire 应成功")
	}
	if !m.AnyRunning() {
		t.Fatal("acquire 后 AnyRunning 应为 true")
	}
	if m.acquire() {
		t.Fatal("已有任务时 acquire 应失败")
	}
	s := NewSession(m, nil)
	m.release(s)
	if m.AnyRunning() {
		t.Fatal("release 后 AnyRunning 应为 false")
	}
	if !m.acquire() {
		t.Fatal("release 后应可再次 acquire")
	}
	m.release(s)
}

// TestManagerCurrentBackgroundEmpty 验证无后台会话时返回 nil。
func TestManagerCurrentBackgroundEmpty(t *testing.T) {
	if got := NewManager().CurrentBackground(); got != nil {
		t.Fatalf("CurrentBackground = %v, want nil", got)
	}
}
