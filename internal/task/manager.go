package task

import "sync"

// Manager 负责进程内“同一时刻仅一个任务运行”的仲裁与后台会话登记。
//
// 所有状态都保存在实例内，通过 NewManager 注入到 Session，避免包级可变状态。
// Manager 可安全并发调用。
type Manager struct {
	mu         sync.Mutex
	running    int
	background *Session
}

// NewManager 创建 Manager。
func NewManager() *Manager {
	return &Manager{}
}

// AnyRunning 报告是否有任务在运行（等价 legacy anyTaskRunning）。
func (m *Manager) AnyRunning() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.running > 0
}

// CurrentBackground 返回当前后台会话；无则 nil（等价 legacy
// currentBackgroundTaskSession）。
//
// 先在 Manager 锁下取指针、释放后再在 Session 锁下判断 background，避免锁嵌套；
// 会话已结束（release 清除指针）时返回 nil。
func (m *Manager) CurrentBackground() *Session {
	m.mu.Lock()
	session := m.background
	m.mu.Unlock()
	if session == nil {
		return nil
	}
	if !session.isBackground() {
		return nil
	}
	return session
}

// acquire 尝试占用全局运行名额；已有任务运行时返回 false。
func (m *Manager) acquire() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.running > 0 {
		return false
	}
	m.running++
	return true
}

// release 释放全局运行名额，并在后台指针是本会话时清除。
func (m *Manager) release(session *Session) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.running > 0 {
		m.running--
	}
	if m.background == session {
		m.background = nil
	}
}

// setBackground 把 session 登记为当前后台会话。
//
// 调用方持 Session 锁调用亦安全：这是本包唯一认可的 session→manager 单向嵌套
// （EnableBackground），与 CurrentBackground 的“先释放 manager 锁再取 Session 锁”
// 不构成反向嵌套或锁环（见 doc.go 锁约定）。
func (m *Manager) setBackground(session *Session) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.background = session
}
