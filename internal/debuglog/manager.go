package debuglog

import (
	"io"
	"strings"
	"sync"
)

// Manager 管理运行期调试日志的接线与重配置。
//
// 负责在启动与配置变更时把标准日志输出切换到“基础输出 + 调试日志文件”或恢复
// 为基础输出：启用时立即创建日志文件并按 error/all 级别过滤写入，关闭时停止写
// 文件且不改变基础输出。依赖通过构造注入（基础输出 writer 与 setOutput 回调），
// 不持有包级可变状态；所有状态切换由 mu 串行化，可与并发日志写入安全配合。
type Manager struct {
	// mu 串行化 Reconfigure 的 logger 替换与 setOutput 调用，避免并发重配乱序。
	mu sync.Mutex
	// path 是日志文件路径，构造后只读。
	path string
	// base 是调试日志之外始终保留的基础输出（生产为 os.Stderr）。
	base io.Writer
	// setOutput 是输出接线函数（生产为 log.SetOutput）；nil 时只构造 logger 不接线。
	setOutput func(io.Writer)
	// logger 是当前生效的调试日志写入器；mu 保护，可能为 nil 或未启用实例。
	logger *Logger
}

// NewManager 构造调试日志管理器。
//
// 参数：
//   - path：日志文件路径；空字符串表示 DefaultPath（运行基准目录）。
//   - base：基础输出 writer，关闭调试或镜像日志时仍写入；nil 时使用 io.Discard。
//   - setOutput：输出接线函数（如 log.SetOutput）；nil 表示仅构造 logger 不接线。
//
// 返回的 Manager 尚未接线，调用方需显式调用 Reconfigure 应用初始 runtime.debug。
// 本函数无副作用，可并发创建多个实例（每个实例相互独立）。
func NewManager(path string, base io.Writer, setOutput func(io.Writer)) *Manager {
	if path == "" {
		path = DefaultPath()
	}
	if base == nil {
		base = io.Discard
	}
	return &Manager{path: path, base: &syncWriter{writer: base}, setOutput: setOutput}
}

// syncWriter 串行化对基础输出的并发写入。
//
// 生产环境基础输出通常是 os.Stderr（本身并发安全），但通过构造注入的任意
// writer（如 strings.Builder）可能不并发安全；Manager 承诺并发日志写入安全，
// 因此统一在此加锁，避免 multiWriter 并发写基础输出产生竞态。
type syncWriter struct {
	mu     sync.Mutex
	writer io.Writer
}

// Write 实现 io.Writer：持锁写入底层 writer 并原样返回结果。
func (w *syncWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.writer.Write(p)
}

// Path 返回实际使用的调试日志文件路径；m 为 nil 时返回空串。
func (m *Manager) Path() string {
	if m == nil {
		return ""
	}
	return m.path
}

// Active 报告当前是否启用调试日志写入；m 为 nil 时返回 false。
//
// 并发安全：持 m.mu 读取 logger，与 Reconfigure 的替换互斥，避免读到正在切换的
// 中间状态；logger 为 nil（尚未 Reconfigure）视为未启用。该锁只做极短的指针读取，
// 不涉及文件 I/O，可供下载预检等高频调用使用。
func (m *Manager) Active() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.logger != nil && m.logger.Active()
}

// Reconfigure 按 runtime.debug 取值重新接线调试日志。
//
// 空/纯空白取值按关闭处理（与配置加载语义一致），避免运行期误启用日志；其它取值
// 仍按 Normalize 语义解析。每次调用都在 mu 内新建 Logger（启用时立即创建日志
// 文件）并原子替换接线：启用时把 setOutput 设为“base + 新 logger.Writer()”，
// 关闭时恢复 base；不会叠加旧 writer，因此同值重复调用也不会重复写日志。
// error↔all 切换立即按新级别过滤。New/touch 与切换在同一临界区完成，使并发重配
// 后最终生效的接线严格对应最后成功加锁的调用，避免先后顺序反转；日志写入经 log
// 包/Logger 自身锁同步，不产生竞态。
func (m *Manager) Reconfigure(setting string) {
	if m == nil {
		return
	}
	if strings.TrimSpace(setting) == "" {
		setting = "false"
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	logger := New(setting, m.path)
	m.logger = logger
	if m.setOutput == nil {
		return
	}
	if !logger.Active() {
		m.setOutput(m.base)
		return
	}
	m.setOutput(io.MultiWriter(m.base, logger.Writer()))
}
