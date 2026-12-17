// Package debuglog 实现运行期调试日志文件写入，恢复 v1 的调试日志能力。
//
// 职责：
//   - 依据 `runtime.debug` 取值（false/true/error/all）决定是否启用及过滤级别；
//   - 启用时把日志追加到运行基准目录下的 `cfdata-debug.log`，超过 50MB 时截断保留
//     最近约 25MB；
//   - 提供按级别过滤的写入入口，供 CLI 与 Web 接入层复用。
//
// 级别语义（对齐 v1）：`error` 只记录错误类日志，`all` 记录全部；true 映射为
// `error`，false 关闭。关闭时本包不创建文件、不改变任何 stdout/stderr 行为。
//
// 并发与状态：Logger 内部用互斥锁串行化“轮转 + 追加”，可被多个 goroutine 并发
// 调用；包本身不含全局可变状态，路径与开关由构造时注入。
package debuglog
