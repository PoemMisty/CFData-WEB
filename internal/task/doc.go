// Package task 负责单任务生命周期、全局单任务仲裁与后台任务快照。
//
// 职责：
//   - Session：以 Start（异步）/Run（同步）执行注入的 TaskFunc，统一处理取消、
//     panic 恢复与结束原因分类（Complete/Stopped/Panic）；
//   - Manager：进程内“同一时刻仅一个任务运行”的仲裁，并登记当前后台会话；
//   - Snapshot：与 legacy backgroundTaskSnapshot 字段/JSON 逐字对齐的进度快照，
//     供接入层在重连或查询时恢复展示；
//   - Observer：接入缝；M5c 已在 ws 层（TaskController）实现，在锁外接收
//     TaskEnded 与 SnapshotUpdated 并映射为 task/ended、task/snapshot 广播。
//
// 与 legacy 的 parity：
//   - 全局单任务仲裁（anyTaskRunning）、开始/停止/完成/停止原因；
//   - 后台标记与快照字段、shouldCancelOnDisconnect 语义；
//   - panic 恢复（OutcomePanic，进程不崩溃）；
//   - 启动时初始化“准备中/任务准备中”快照。
//
// 与 legacy 的差异（有意）：
//   - 以注入的 Manager 取代包级全局计数/全局后台指针，无全局可变状态；
//   - Start/Run 接收父 ctx（legacy 用 context.Background()），便于接线层统一取消；
//   - 以 Outcome/Result + Observer 取代直接发送 WS 的 task_complete/task_stopped；
//     业务编排与“WS 消息→快照字段”的映射由接入层（M5c TaskController）完成；
//   - Run 在 busy 时返回 ErrBusy（legacy 返回 context.Canceled）；
//   - 有意差异（后台任务/断连取消）：接入层（M5c/M5d）不启用后台任务、不主动
//     下发 task/background、无 run_in_background 类上行，也不接 OnDisconnect 任务
//     取消；所有任务统一使用脱离连接的父 ctx，断线/刷新继续，重连由 task/query
//     恢复。库层保留 EnableBackground/ShouldCancelOnDisconnect/CurrentBackground
//     能力但接入层未接线（接入层有意不接线；消息契约见
//     `web/src/lib/ws/protocol.ts`）。
//
// 取消策略（给接入层）：不要把 HTTP/WS 请求的 ctx 直接传给 Start；任务应使用服务级
// 或脱离连接的父 ctx。库层仍保留 ShouldCancelOnDisconnect 语义（调用 Stop 置“正在
// 停止”快照，或 CancelSilently 不改快照），但 v2 接入层不启用断连取消路径（不接
// OnDisconnect）。所有入口接收 context.Context。
//
// 锁约定：Manager 锁与 Session 锁仅存在单向嵌套——EnableBackground 持 Session 锁
// 调用 manager.setBackground（session→manager）；其余路径均先释放一把锁再取另一把，
// CurrentBackground 不持 manager 锁取 Session 锁，故不存在反向嵌套与锁环。Observer
// 回调一律在释放 Session 锁后调用，因此回调内可安全调用 Snapshot()。本包仅依赖
// 标准库，不导入业务包。
package task
