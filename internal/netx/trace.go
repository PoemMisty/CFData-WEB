package netx

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// TraceOptions 描述一次 trace 请求，字段语义与 HTTPingOptions 相同。
type TraceOptions struct {
	// IP 是目标 IP。
	IP string
	// Port 是目标端口，同时决定默认使用 http 还是 https。
	Port int
	// Timeout 是本次请求总超时（拨号 + 请求）；<=0 使用 DefaultTimeout。
	Timeout time.Duration
	// Dialer 是可选拨号器；nil 使用带超时的默认拨号器。
	Dialer *Dialer
	// TLSConfig 是可选 TLS 配置；为 nil 且判定为 TLS 时一律使用内嵌根证书池
	// （不使用系统 CA），并以目标主机名作为 SNI。
	TLSConfig *tls.Config
	// URL 是可选请求 URL；为空时按端口 scheme 拼出 TraceURL。
	URL string
	// Host 是可选请求 Host 头；为空时按 URL/默认 TraceHost 推导。
	Host string
}

// TraceResult 是一次 trace 请求的完整结果。
type TraceResult struct {
	// Latency 是从发起请求到收到响应头的 TTFB。
	Latency time.Duration
	// DialLatency 是 TCP 握手耗时（从拨号开始到连接建立），不含 TLS/HTTP 时间。
	// 官方 tcping 扫描以该值作为延迟口径；仅成功建立连接时有效。
	DialLatency time.Duration
	// StatusCode 是 HTTP 状态码。
	StatusCode int
	// Body 是响应体（最多 4096 字节）。
	Body string
	// Trace 是 ParseTrace(Body) 的结果；仅 2xx 时填充。
	Trace map[string]string
}

// FetchTrace 复用既有连接发起一次 trace 请求，返回 TTFB、状态码、body 与解析
// 后的 trace，并附带 TCP 握手耗时 DialLatency。
//
// 与 HTTPing 共用同一套目标解析/拨号/transport/请求逻辑：先建立到 IP:Port 的
// TCP 连接，再通过 transport 复用该连接发起请求；请求固定 User-Agent
// Mozilla/5.0、req.Close=true，body 读取上限 4096 字节。非 2xx 时仍返回带
// StatusCode 的 TraceResult，同时返回非 nil 错误（相对 legacy 官方扫描的改进）。
// IP/端口非法、URL 非法、拨号或读取失败返回 nil 结果与错误。
func FetchTrace(ctx context.Context, opts TraceOptions) (*TraceResult, error) {
	if strings.TrimSpace(opts.IP) == "" {
		return nil, errors.New("netx: FetchTrace 目标 IP 不能为空")
	}
	if opts.Port < 1 || opts.Port > 65535 {
		return nil, fmt.Errorf("netx: FetchTrace 目标端口非法: %d", opts.Port)
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	probeOpts := HTTPingOptions{
		IP:        opts.IP,
		Port:      opts.Port,
		Timeout:   timeout,
		Dialer:    opts.Dialer,
		TLSConfig: opts.TLSConfig,
		URL:       opts.URL,
		Host:      opts.Host,
	}
	target, err := parseHTTPProbeTarget(probeOpts)
	if err != nil {
		return nil, err
	}
	dialStart := time.Now()
	conn, err := dialProbe(ctx, probeOpts, timeout)
	if err != nil {
		return nil, err
	}
	// 单独度量 TCP 握手耗时，供官方 tcping 扫描使用（Latency 只覆盖后续请求）。
	dialLatency := time.Since(dialStart)
	defer conn.Close()

	transport := newProbeTransport(conn, target, probeOpts)
	defer transport.CloseIdleConnections()

	req, err := buildProbeRequest(ctx, target)
	if err != nil {
		return nil, err
	}
	resp, err := doProbeRequest(transport, timeout, req)
	if err != nil {
		return nil, err
	}
	result := &TraceResult{
		Latency:     resp.ttfb,
		DialLatency: dialLatency,
		StatusCode:  resp.statusCode,
		Body:        resp.body,
	}
	if resp.statusCode < http.StatusOK || resp.statusCode >= http.StatusMultipleChoices {
		return result, fmt.Errorf("netx: FetchTrace 非 2xx 响应: %d", resp.statusCode)
	}
	result.Trace = ParseTrace(resp.body)
	return result, nil
}
