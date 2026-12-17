// Package reallink 负责非标链路的真实 TCP/TLS/HTTP 复验。
//
// 本包对候选 ip:port 建立真实 TCP 连接，执行 TLS 握手（探针语义下
// InsecureSkipVerify=true）并发送原始 HTTP 请求，校验探针返回的状态码、响应体
// 大小与 JSON 标记（probe 含 "cfdata"、ip 合法），据此决定保留或剔除。
//
// 并发复验由 Filter 通过 internal/pool 限流执行；取消时按 legacy 语义保留全部
// 已给结果并返回 ctx.Err()。探针返回 429 归类为 rate_limited；连续限流达到阈值
// （默认 3，对齐 V1 官方测速）时提前停止派发并返回 RateLimited=true（父 ctx 未取消
// 时 error 为 nil），单次 429 会按退避时长（默认 1s、ctx 感知）等待后继续；非 429
// 的成功/失败重置连续计数。其余失败统一归类为 tcp_connect_failed /
// tls_setup_failed / tls_handshake_failed / http_write_failed / http_read_failed /
// http_bad_status / invalid_response；入口校验错误（空 Host、非法端口）或注入
// check 返回的非取消错误记为 check_failed（非探针网络失败），并通过 Failure 与
// OnFailure 始终可观测。
//
// 拨号器（*netx.Dialer）与 TLS 配置均可注入，便于复用自定义 DNS 与确定性测试；
// 本包不持有全局可变状态，入口均接收 context.Context。
package reallink
