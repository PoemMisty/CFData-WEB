// Package proxycheck 提供 v1「地区/代理环境探测」的可复用实现。
//
// 职责：
//   - 依据 Cloudflare trace 返回的网络地区标签，给出是否应告警的纯策略判断；
//   - 通过调用方注入的 *http.Client 请求 Cloudflare trace，解析 loc 行并在
//     同一 ctx 内最多重试 3 次；
//   - 统一使用 CFData-WEB/<version> 作为 User-Agent，失败原因脱敏后返回。
//
// 依赖：仅依赖标准库与 internal/netx 的 URL 脱敏工具，不依赖 config、cli、
// transport 等上层包，也不持有任何包级可变状态；HTTP 客户端、超时上下文与
// 日志出口均由调用方注入。
//
// 并发：本包函数均为纯函数或只读给定 client，可并发调用；调用方需保证传入的
// *http.Client 可并发使用（标准 *http.Client 满足）。
package proxycheck
