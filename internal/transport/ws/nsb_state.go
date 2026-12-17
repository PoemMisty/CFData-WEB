package ws

import (
	"sync"

	"github.com/PoemMisty/CFData-WEB/internal/model"
)

// nsbState 保存实例内最近一次成功非标扫描的命中结果。
//
// 语义与 officialState 对齐：使用独立互斥锁保护切片；新扫描成功后整体替换，
// 重启后自然清空，不落盘。reallink/start 始终读取该状态作为复验目标（请求负载
// 不含 targets）；链路复验成功后也用保留项（reallink.Result.Kept）整体替换该
// 状态，使后续复验/操作基于最新可用的非标结果。
//
// 并发约束：set 与 last 可被不同 goroutine 并发调用；返回值总是副本，调用方
// 修改不会影响内部状态。本类型无包级可变状态。
type nsbState struct {
	// mu 保护 lastResults。
	mu sync.Mutex
	// lastResults 是最近一次成功非标扫描（或链路复验保留项）的结果。
	lastResults []model.IPTestResult
}

// set 用 results 整体替换最近非标结果（复制底层数组）。
//
// 参数 results 可为 nil，表示清空；复制后调用方再修改入参不会影响内部状态。
func (s *nsbState) set(results []model.IPTestResult) {
	s.mu.Lock()
	s.lastResults = append([]model.IPTestResult(nil), results...)
	s.mu.Unlock()
}

// last 返回最近非标结果的副本；无结果时返回 nil。
//
// 返回值可被调用方自由修改，不会影响内部状态。
func (s *nsbState) last() []model.IPTestResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]model.IPTestResult(nil), s.lastResults...)
}
