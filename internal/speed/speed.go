package speed

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/netx"
)

// 测速失败原因常量。取值用于日志/统计与前端分类，避免把自然语言当作分类键。
const (
	// ReasonURLParse 表示测速地址解析失败。
	ReasonURLParse = "url_parse_failed"
	// ReasonRequestBuild 表示 HTTP 请求构造失败。
	ReasonRequestBuild = "request_build_failed"
	// ReasonConnect 表示建立连接或发送/接收请求阶段失败。
	ReasonConnect = "connect_failed"
	// ReasonHTTPStatus 表示响应非 2xx（除 429 外）。
	ReasonHTTPStatus = "http_bad_status"
	// ReasonRateLimited 表示响应 429，触发速率限制。
	ReasonRateLimited = "rate_limited"
	// ReasonDownload 表示读取响应体时发生非 EOF 错误。
	ReasonDownload = "download_failed"
	// ReasonNoData 表示在窗口内没有读到任何数据。
	ReasonNoData = "no_data"
	// ReasonDuration 表示测量耗时非正，无法计算速率。
	ReasonDuration = "duration_invalid"
	// ReasonCanceled 表示被调用方 context 取消。
	ReasonCanceled = "canceled"
)

// 测速默认参数。默认值对齐 legacy NSB 测速（窗口 10s、上限 200MiB）。
const (
	// defaultWindow 是默认读取窗口。
	defaultWindow = 10 * time.Second
	// defaultMaxBytes 是默认最大读取字节数（200MiB）。
	defaultMaxBytes int64 = 200 * 1024 * 1024
	// defaultDialTimeout 是固定到被测 ip:port 的拨号超时。
	defaultDialTimeout = 5 * time.Second
	// tlsHandshakeTimeout 是 TLS 握手超时。
	tlsHandshakeTimeout = 10 * time.Second
	// readBufferSize 是单次读取缓冲区大小（与 legacy 一致）。
	readBufferSize = 32 * 1024
	// chunkBufferSize 是读取结果通道缓冲深度。
	chunkBufferSize = 16
	// statusDrainLimit 是非 2xx 响应体的丢弃上限。
	statusDrainLimit int64 = 4096
)

// Failure 描述一次测速失败。
//
// 指针类型可直接作为 Measurement.Failure，nil 表示没有失败。Failure 在构造后只读，
// 可安全跨 goroutine 传递（但不要并发修改同一实例）。
type Failure struct {
	// Reason 是失败分类，取值为本包 reason 常量。
	Reason string
	// StatusCode 是 HTTP 状态码；仅 HTTP 状态类失败非零。
	StatusCode int
	// Detail 是便于诊断的补充信息。
	Detail string
}

// Error 返回用于日志的失败描述，包含 reason 与 detail；nil 接收者返回空串。
func (f *Failure) Error() string {
	if f == nil {
		return ""
	}
	if f.StatusCode != 0 {
		return fmt.Sprintf("speed: %s (status=%d): %s", f.Reason, f.StatusCode, f.Detail)
	}
	if f.Detail != "" {
		return fmt.Sprintf("speed: %s: %s", f.Reason, f.Detail)
	}
	return "speed: " + f.Reason
}

// Text 返回 legacy 兼容的展示文本。
//
// 429 速率限制返回“测速失败（速率限制）”，其余统一返回“测速失败”，与 legacy
// formatSpeedHTTPFailure 一致；nil 接收者按普通失败处理。
func (f *Failure) Text() string {
	if f != nil && f.Reason == ReasonRateLimited {
		return "测速失败（速率限制）"
	}
	return "测速失败"
}

// Measurement 是单个 ip:port 的测速结果。
type Measurement struct {
	// Index 是该结果在输入批次中的下标；单独 Measure 时为 0。
	Index int
	// IP 是被测目标 IP。
	IP string
	// Port 是被测目标端口。
	Port int
	// Tested 表示是否已实际完成一次测量尝试（含探测失败）；取消时为 false。
	Tested bool
	// MBps 是下载速率，单位 MB/s；失败时为 0。
	MBps float64
	// Text 是展示文本：成功为 "%.2fMB/s"；已测试失败为 Failure.Text()；
	// 取消（未测试）为空串，使 SpeedStatus 仍判为 untested。
	Text string
	// Qualified 表示是否达到批量测速的合格阈值；单独 Measure 恒为 false。
	Qualified bool
	// Failure 是失败明细；成功时为 nil。
	Failure *Failure
}

// Options 是单次测速参数。
type Options struct {
	// IP 是被测目标 IP，必填。
	IP string
	// Port 是被测目标端口，取值 1..65535。
	Port int
	// URL 是测速地址；可传 auto/空（入口会经 ResolveURL 回退到 DefaultURL），其余
	// 原样解析。Measure 自身不选源；可用性选源由同包 Selector 在调用前完成。
	URL string
	// EnableTLS 仅在 URL 无 scheme 时作为 fallback scheme（true=https）；URL 自带
	// scheme 时以 URL 为准。
	EnableTLS bool
	// Dialer 是可选的拨号器；nil 时使用 netx.Dialer（强制内置 DNS）。拨号目标始终固定为 IP:Port。
	Dialer *netx.Dialer
	// TLSConfig 是可选的 TLS 配置；nil 且 https 时使用 netx.TLSConfig(host)。
	// 提供时会克隆后补全空 ServerName，不修改入参。
	TLSConfig *tls.Config
	// Window 是读取窗口；<=0 使用 defaultWindow(10s)。
	Window time.Duration
	// MaxBytes 是读取字节上限；==0 使用 defaultMaxBytes(200MiB)，负数表示不限。
	MaxBytes int64
	// Timeout 是整个请求的超时；<=0 使用 Window+5s。
	Timeout time.Duration
	// dial 仅用于同包测试注入固定拨号；nil 时按 IP/Port/Dialer 拨号。
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Measure 对单个 ip:port 测速。
//
// 返回值约定：
//   - IP 为空或端口越界返回非 nil error（参数非法）；
//   - URL 先经 ResolveURL（空/auto/自动选择→DefaultURL）再解析；解析失败返回
//     Measurement（Failure.Reason=url_parse_failed）与 nil error；
//   - 其余网络/协议/读取失败写入 Measurement.Failure，error 为 nil；
//   - ctx 取消返回 Measurement{Failure: canceled} 与 ctx.Err()。
//
// 速率统一按 MB/s 计算：bytes / seconds / 1024 / 1024。计时自收到响应头后开始
// （同 legacy official），不含拨号/TLS/TTFB。拨号固定到被测 ip:port，读取受
// Window/MaxBytes 约束，停止时会关闭响应体并等待读协程退出，避免泄漏。
func Measure(ctx context.Context, opts Options) (Measurement, error) {
	ip := strings.TrimSpace(opts.IP)
	if ip == "" {
		return Measurement{}, errors.New("speed: 目标 IP 不能为空")
	}
	if opts.Port < 1 || opts.Port > 65535 {
		return Measurement{}, fmt.Errorf("speed: 端口非法: %d", opts.Port)
	}
	parsed, err := ParseURL(ResolveURL(opts.URL), fallbackScheme(opts.EnableTLS))
	if err != nil {
		return failedMeasurement(ip, opts.Port, &Failure{Reason: ReasonURLParse, Detail: err.Error()}), nil
	}
	return executeMeasure(ctx, ip, opts, parsed, resolveTiming(opts))
}

// measureTiming 汇总测速的窗口/上限/超时默认值。
type measureTiming struct {
	// window 是读取窗口。
	window time.Duration
	// maxBytes 是读取字节上限（<=0 表示不限）。
	maxBytes int64
	// timeout 是整个请求的超时。
	timeout time.Duration
}

// resolveTiming 按 legacy 默认值解析窗口、字节上限与超时。
//
// Window<=0 用 10s；MaxBytes==0 用 200MiB（负数保持“不限”）；Timeout<=0 用
// Window+5s。
func resolveTiming(opts Options) measureTiming {
	timing := measureTiming{window: opts.Window, maxBytes: opts.MaxBytes, timeout: opts.Timeout}
	if timing.window <= 0 {
		timing.window = defaultWindow
	}
	if timing.maxBytes == 0 {
		timing.maxBytes = defaultMaxBytes
	}
	if timing.timeout <= 0 {
		timing.timeout = timing.window + 5*time.Second
	}
	return timing
}

// executeMeasure 执行请求、状态校验与窗口化读取，返回测量结果。
//
// 取消返回 canceled 结果与 ctx.Err()；其余失败写入 Measurement.Failure 与 nil
// error。成功按 MB/s 计算并格式化文本。
func executeMeasure(ctx context.Context, ip string, opts Options, parsed *url.URL, timing measureTiming) (Measurement, error) {
	transport := buildSpeedTransport(parsed, opts, ip)
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: timing.timeout}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return failedMeasurement(ip, opts.Port, &Failure{Reason: ReasonRequestBuild, Detail: err.Error()}), nil
	}
	req.Host = parsed.Host
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("Accept-Encoding", "identity")

	resp, err := client.Do(req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return canceledMeasurement(ip, opts.Port), ctxErr
		}
		return failedMeasurement(ip, opts.Port, &Failure{Reason: ReasonConnect, Detail: err.Error()}), nil
	}
	defer resp.Body.Close()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, statusDrainLimit))
		return failedMeasurement(ip, opts.Port, statusFailure(resp.StatusCode)), nil
	}

	start := time.Now()
	total, readErr := readWindowed(ctx, resp.Body, timing.window, timing.maxBytes)
	if readErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return canceledMeasurement(ip, opts.Port), ctxErr
		}
		return failedMeasurement(ip, opts.Port, &Failure{Reason: ReasonDownload, Detail: readErr.Error()}), nil
	}
	if total <= 0 {
		return failedMeasurement(ip, opts.Port, &Failure{Reason: ReasonNoData, Detail: "窗口内未读取到数据"}), nil
	}
	duration := time.Since(start)
	if duration <= 0 {
		return failedMeasurement(ip, opts.Port, &Failure{Reason: ReasonDuration, Detail: "测速耗时异常"}), nil
	}
	mbps := float64(total) / duration.Seconds() / 1024 / 1024
	return Measurement{
		IP:     ip,
		Port:   opts.Port,
		Tested: true,
		MBps:   mbps,
		Text:   fmt.Sprintf("%.2fMB/s", mbps),
	}, nil
}

// readChunk 是读协程向主循环传递的单块读取结果。
type readChunk struct {
	// n 是本次读取的字节数。
	n int
	// err 是本次读取返回的错误（io.EOF 表示正常结束）。
	err error
}

// readWindowed 在窗口或字节上限内读取 body，返回累计字节与终止错误。
//
// 以读协程 + 缓冲通道 + 定时器实现，避免阻塞主循环。终止条件：
//   - 窗口到期或累计字节达到 maxBytes（maxBytes>0）→ 返回 (total, nil)；
//   - 读到 io.EOF → 返回 (total, nil)；
//   - 读到其它错误 → 返回 (total, err)；
//   - ctx 取消 → 返回 (total, ctx.Err())。
//
// 任何终止路径都会关闭 body 并等待读协程退出，保证无 goroutine 泄漏。body 必须是
// 可被 Close 解除阻塞的 ReadCloser（net/http 响应体满足）。
func readWindowed(ctx context.Context, body io.ReadCloser, window time.Duration, maxBytes int64) (int64, error) {
	readerCtx, readerCancel := context.WithCancel(ctx)
	defer readerCancel()
	chunks := make(chan readChunk, chunkBufferSize)
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		buf := make([]byte, readBufferSize)
		for {
			n, err := body.Read(buf)
			select {
			case chunks <- readChunk{n: n, err: err}:
			case <-readerCtx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()
	stop := func() {
		readerCancel()
		_ = body.Close()
		<-readerDone
	}
	timer := time.NewTimer(window)
	defer timer.Stop()

	var total int64
	for {
		select {
		case <-ctx.Done():
			total += drainChunks(chunks)
			stop()
			return total, ctx.Err()
		case <-timer.C:
			total += drainChunks(chunks)
			stop()
			return total, nil
		case chunk := <-chunks:
			if chunk.n > 0 {
				total += int64(chunk.n)
			}
			if maxBytes > 0 && total >= maxBytes {
				stop()
				return total, nil
			}
			if chunk.err != nil {
				stop()
				if errors.Is(chunk.err, io.EOF) {
					return total, nil
				}
				return total, chunk.err
			}
		}
	}
}

// drainChunks 非阻塞地取出通道中已到达的字节数，用于终止前尽量统计已读数据。
func drainChunks(chunks <-chan readChunk) int64 {
	var n int64
	for {
		select {
		case chunk := <-chunks:
			if chunk.n > 0 {
				n += int64(chunk.n)
			}
		default:
			return n
		}
	}
}

// buildSpeedTransport 构造固定拨号到 ip:port 的 HTTP transport。
//
// 关闭压缩以测量原始字节；https 时注入 TLS 配置（缺省用 netx.TLSConfig）。
func buildSpeedTransport(parsed *url.URL, opts Options, ip string) *http.Transport {
	transport := &http.Transport{
		DialContext:         speedDial(opts, ip),
		TLSHandshakeTimeout: tlsHandshakeTimeout,
		DisableCompression:  true,
	}
	if parsed.Scheme == "https" {
		transport.TLSClientConfig = speedTLSConfig(parsed.Hostname(), opts.TLSConfig)
	}
	return transport
}

// speedDial 返回固定拨号到 ip:port 的 DialContext。
//
// 注入的测试 dial 优先；否则使用带 defaultDialTimeout 的独立子 context 拨号，
// 可复用 netx.Dialer（支持自定义 DNS）。忽略 transport 传入的 addr，始终连到被测
// 目标，避免被 URL 中的 host 覆盖。
func speedDial(opts Options, ip string) func(context.Context, string, string) (net.Conn, error) {
	if opts.dial != nil {
		return opts.dial
	}
	port := opts.Port
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		dialCtx, cancel := context.WithTimeout(ctx, defaultDialTimeout)
		defer cancel()
		target := net.JoinHostPort(ip, strconv.Itoa(port))
		if opts.Dialer != nil {
			return opts.Dialer.DialContext(dialCtx, "tcp", target)
		}
		dialer := &netx.Dialer{Timeout: defaultDialTimeout}
		return dialer.DialContext(dialCtx, "tcp", target)
	}
}

// speedTLSConfig 返回 TLS 配置。
//
// cfg 为 nil 时使用 netx.TLSConfig(host)；否则克隆后补全空 ServerName，不修改
// 调用方配置。
func speedTLSConfig(host string, cfg *tls.Config) *tls.Config {
	if cfg == nil {
		return netx.TLSConfig(host)
	}
	clone := cfg.Clone()
	if clone.ServerName == "" {
		clone.ServerName = host
	}
	return clone
}

// statusFailure 把非 2xx 状态码映射为失败记录；429 归类为速率限制。
func statusFailure(statusCode int) *Failure {
	reason := ReasonHTTPStatus
	if statusCode == http.StatusTooManyRequests {
		reason = ReasonRateLimited
	}
	return &Failure{
		Reason:     reason,
		StatusCode: statusCode,
		Detail:     fmt.Sprintf("status=%d", statusCode),
	}
}

// failedMeasurement 构造一个已测试但失败的 Measurement。
func failedMeasurement(ip string, port int, f *Failure) Measurement {
	return Measurement{
		IP:      ip,
		Port:    port,
		Tested:  true,
		Text:    f.Text(),
		Failure: f,
	}
}

// canceledMeasurement 构造被取消的 Measurement（未测试）。
//
// Text 保持空串、Tested=false，使 SpeedStatus 与 legacy NSB 取消时“跳过写入、
// 保持未测速”的语义一致；Failure 仍保留 canceled 原因供调用方观测。
func canceledMeasurement(ip string, port int) Measurement {
	return Measurement{
		IP:      ip,
		Port:    port,
		Failure: &Failure{Reason: ReasonCanceled, Detail: "测速任务已终止"},
	}
}

// fallbackScheme 把 EnableTLS 转为 fallback scheme。
func fallbackScheme(enableTLS bool) string {
	if enableTLS {
		return "https"
	}
	return "http"
}
