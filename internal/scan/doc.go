// Package scan 编排 official、nsb 与 compact 三类扫描任务。
//
// 本包职责概览：
//   - official：IP 段解析与抽样（Source、ParseIPList、SampleIPv4/SampleIPv6）、
//     tcping/httping trace 扫描（RunOfficial）、数据中心聚合，以及对候选 IP 的
//     多次延迟详细测试（RunDetailedTest）。
//   - nsb：非标输入多格式解析（ParseNSBInputs）、域名展开（ResolveEndpoints 与
//     带进度回调的 ResolveEndpointsWithProgress）、非标扫描/排序/CSV 导出
//     （RunNSB、SortNSBResults、NSBCSVHeaders/NSBCSVRow）。
//   - compact：本地 IPv4 /24 归并、随机末位轮询、连续空轮停止（RunCompactIPv4）。
//
// 通用约定：Source、*netx.Dialer、TraceProber、LocationLookup、ASNLookup 均由
// 调用方注入，context 贯穿扫描入口并支持取消；本包不持有全局可变状态，所有状态
// 局限在单次调用内，worker 并发由 internal/pool 限流。依赖注入同时便于确定性测试。
package scan
