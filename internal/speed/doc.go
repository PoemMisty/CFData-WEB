// Package speed 负责单点、批量与并发测速及测速地址解析。
//
// 职责：
//   - 单点测速（Measure）：固定拨号到被测 ip:port，向真实测速地址发起 GET，
//     在窗口/字节上限内读取响应体并计算下载速率；
//   - 批量测速（RunBatch）：基于 internal/pool 的 RunLimited 并发执行，合格数达到
//     上限即停止派发，并支持连续速率限制提前停止；
//   - 测速地址解析（ResolveURL/ParseURL/CandidateURLs）：统一处理无 scheme、// 前缀
//     与 auto 输入。
//
// 速率口径：全部统一为 MB/s（bytes / seconds / 1024 / 1024）。计时自“收到响应头后”
// 起算（读取窗口内），与 legacy official `runWindowedSpeedTest` 一致；legacy NSB
// `runNSBDownloadSpeed` 则自 client.Do 前起算（分母含拨号+TLS+TTFB），故同条件下
// NSB 的 v2 读数略高，可能影响阈值边缘判定。legacy NSB 内部使用 KB/s、CSV 导出时
// 再 /1024 转 MB/s，v2 在模型层即统一为 MB/s，避免单位回归。
//
// 并发与取消：所有入口接收 context.Context。Measure 的取消返回 canceled 失败、空
// Text（未测试）与 ctx.Err()；RunBatch 使用内部 child context 在连续限速时停止派发，
// 父 ctx 未取消时返回 nil error + RateLimited=true，父 ctx 取消时返回已完成结果与父
// ctx.Err()；其余错误（含 pool 捕获的任务 panic）原样返回，不吞错。读取窗口与字节
// 上限用读协程 + 缓冲通道 + 定时器实现，任何终止路径都会关闭响应体并等待读协程退出，
// 避免 goroutine 泄漏。本包不持有全局可变状态，可并发调用。
//
// 与 legacy 的差异：统一 MB/s（见上，含计时起算点差异）；默认窗口 10s、上限 200MiB
// （official 的 6s/不限由调用方通过 Options 调整）；auto/空地址在 Measure/RunBatch
// 入口统一回退内置源 OKLURL，真正的“可用性自动选源”由 Selector（selector.go）在
// CLI/WS 构造测速项之前完成：内置源（内置 speed.okl.abrdns.com 优先、CF 官方备用）
// 经短探测判定可用性，内置源优先、内置源已测不可用则回退 CF 官方源、未测视为可用、
// 两者都不可用回退 CF 官方源；不做 ISP/移动判定；限速连续阈值可配置；Pause 仅在单线程生效；TLS 根证书
// 与 legacy 差异：全平台仅使用内嵌 ca-certificates.crt，不读取或回退系统证书池
// （经 netx.TLSConfig 与 netx 内部根证书池）；证书不入库，构建/测试前由
// scripts/fetch-ca.sh 下载；已测试
// 失败展示 429→“测速失败（速率限制）”（对齐 official），其余统一“测速失败”，取消项
// 则 Tested=false、Text 为空（SpeedStatus=untested，对齐 legacy NSB 取消跳过写入），
// 下游须以 Tested 判断是否测速。
package speed
