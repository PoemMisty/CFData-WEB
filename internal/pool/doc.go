// Package pool 提供受限并发的通用 worker 池。
//
// 职责：
//   - 以固定数量的 worker + jobs 通道执行 total 个任务，避免为每个任务单独
//     启动 goroutine（total 可能很大）；
//   - 支持 context 取消：取消后不再派发新任务，返回 ctx.Err()；
//   - 支持进度回调（按已完成任务数原子计数，回调串行化）；
//   - 单个任务 panic 会被 recover 并记录，不影响其它任务，全部结束后返回
//     首个 panic 错误；
//   - RunLimited 在“已接受”结果达到上限后停止派发与执行新任务，保证接受数
//     严格不超过 limit。
//
// 并发与状态：本包不持有全局可变状态；所有状态局限在单次 Run/RunLimited
// 调用内。池本身可被多个 goroutine 并发调用（每次调用相互独立）。
//
// 覆盖率说明：pool 的若干 select 调度分支随运行时调度而变，单次覆盖率会有
// 小幅波动（实测非 race 约 96–100%，-race -cover 约 100%）；请以确定性用例
// 为准，不要把单次数值当作固定阈值。
package pool
