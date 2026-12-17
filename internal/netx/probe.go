package netx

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
)

// IsTLSPort 判断端口是否属于 CF 常见 TLS 端口。
//
// 与 legacy 保持一致：443、2053、2083、2087、2096、8443 视为 TLS。
func IsTLSPort(port int) bool {
	switch port {
	case 443, 2053, 2083, 2087, 2096, 8443:
		return true
	default:
		return false
	}
}

// ProbeOptions 是 TCPing 的参数。
type ProbeOptions struct {
	// IP 是目标 IP。
	IP string
	// Port 是目标端口。
	Port int
	// Timeout 是本次探测超时；<=0 使用 DefaultTimeout。
	Timeout time.Duration
	// Dialer 是可选拨号器；nil 使用带超时的默认拨号器。
	Dialer *Dialer
}

// TCPing 测量到目标 IP:Port 的 TCP 握手耗时。
//
// 超时由 opts.Timeout 控制（<=0 使用 DefaultTimeout），并通过派生 context
// 强制生效；context 取消/超时错误会原样返回，可用 errors.Is/ctx.Err 判断。
func TCPing(ctx context.Context, opts ProbeOptions) (time.Duration, error) {
	if strings.TrimSpace(opts.IP) == "" {
		return 0, errors.New("netx: TCPing 目标 IP 不能为空")
	}
	if opts.Port < 1 || opts.Port > 65535 {
		return 0, fmt.Errorf("netx: TCPing 目标端口非法: %d", opts.Port)
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dialer := opts.Dialer
	if dialer == nil {
		dialer = &Dialer{Timeout: timeout}
	}
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(opts.IP, strconv.Itoa(opts.Port)))
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	return time.Since(start), nil
}

// HTTPingOptions 是 HTTPing 的参数。
type HTTPingOptions struct {
	// IP 是目标 IP。
	IP string
	// Port 是目标端口，同时决定默认使用 http 还是 https。
	Port int
	// Timeout 是本次探测总超时（拨号 + 请求）；<=0 使用 DefaultTimeout。
	Timeout time.Duration
	// Dialer 是可选拨号器；nil 使用带超时的默认拨号器。
	Dialer *Dialer
	// TLSConfig 是可选 TLS 配置；为 nil 且判定为 TLS 时，一律使用内嵌根证书池
	// （不使用系统 CA）并以目标主机名（URL 覆盖时为 URL 主机名，不含端口；否则
	// TraceHost）作为 ServerName（SNI）。
	TLSConfig *tls.Config
	// URL 是可选请求 URL；为空时按端口 scheme 拼出 TraceURL。提供 URL 时以其
	// scheme 决定是否 TLS，缺少 scheme 会返回错误；未显式提供 Host 时默认使用
	// URL 的 Host（含端口）。
	URL string
	// Host 是可选请求 Host 头；为空时默认 TraceHost（URL 覆盖时为 URL 的 Host，
	// 含端口，保留 legacy 自定义 URL 的端口语义）。
	Host string
}

// httpProbeTarget 是 HTTPing 解析后的目标信息。
type httpProbeTarget struct {
	// reqURL 是最终请求的完整 URL。
	reqURL string
	// isTLS 表示是否使用 https。
	isTLS bool
	// host 是请求 Host 头；URL 覆盖时可能包含端口。
	host string
	// serverName 是 TLS ServerName（SNI），始终不含端口。
	serverName string
}

// HTTPing 测量一次 trace 请求的 TTFB（到响应头）。
//
// 行为与 legacy 对齐：先建立到 IP:Port 的 TCP 连接，再通过 http.Transport
// 复用同一条连接发起请求；计时从发起 HTTP 请求开始到收到响应头，因此包含
// TLS 握手但不包含前置 TCP 拨号。请求固定 User-Agent: Mozilla/5.0、
// req.Close=true。非 2xx、连接失败、读取失败均返回错误。
//
// 超时为整体超时（拨号 + 请求），与 legacy 中拨号与 client 各自计时的差异属
// 有意行为变化。URL 覆盖时以 scheme 决定是否 TLS；未提供 Host 时 Host 头
// 使用 URL 的 Host（含端口，保留 legacy 端口语义），TLS SNI 使用 url.Hostname()。
func HTTPing(ctx context.Context, opts HTTPingOptions) (time.Duration, error) {
	if strings.TrimSpace(opts.IP) == "" {
		return 0, errors.New("netx: HTTPing 目标 IP 不能为空")
	}
	if opts.Port < 1 || opts.Port > 65535 {
		return 0, fmt.Errorf("netx: HTTPing 目标端口非法: %d", opts.Port)
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	target, err := parseHTTPProbeTarget(opts)
	if err != nil {
		return 0, err
	}
	conn, err := dialProbe(ctx, opts, timeout)
	if err != nil {
		return 0, err
	}
	defer conn.Close()

	transport := newProbeTransport(conn, target, opts)
	defer transport.CloseIdleConnections()

	req, err := buildProbeRequest(ctx, target)
	if err != nil {
		// target 已由 parseHTTPProbeTarget 校验，此分支通常不可达（防御性返回）。
		return 0, err
	}
	resp, err := doProbeRequest(transport, timeout, req)
	if err != nil {
		return 0, err
	}
	if resp.statusCode < http.StatusOK || resp.statusCode >= http.StatusMultipleChoices {
		return 0, fmt.Errorf("netx: 探测非 2xx 响应: %d", resp.statusCode)
	}
	return resp.ttfb, nil
}

// parseHTTPProbeTarget 依据 opts 解析请求 URL、scheme、Host 头与 TLS SNI。
//
// URL 为空时按端口是否 TLS 组装 TraceURL，Host 头与 SNI 默认均为 TraceHost。
// URL 覆盖时以其 scheme 决定是否 TLS；缺少 scheme 或主机名返回错误。未显式
// 提供 Host 时 Host 头使用 url.Host（含端口，保留 legacy 自定义 URL 的端口
// 语义），SNI 始终使用 url.Hostname()（不含端口）。
func parseHTTPProbeTarget(opts HTTPingOptions) (httpProbeTarget, error) {
	host := strings.TrimSpace(opts.Host)
	raw := strings.TrimSpace(opts.URL)
	if raw == "" {
		isTLS := IsTLSPort(opts.Port)
		scheme := "http"
		if isTLS {
			scheme = "https"
		}
		if host == "" {
			host = TraceHost
		}
		return httpProbeTarget{
			reqURL:     scheme + "://" + TraceURL,
			isTLS:      isTLS,
			host:       host,
			serverName: TraceHost,
		}, nil
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return httpProbeTarget{}, fmt.Errorf("netx: 解析探测 URL 失败: %w", err)
	}
	if parsed.Scheme == "" {
		return httpProbeTarget{}, fmt.Errorf("netx: 探测 URL 缺少 scheme: %q", raw)
	}
	if parsed.Hostname() == "" {
		return httpProbeTarget{}, fmt.Errorf("netx: 探测 URL 缺少主机名: %q", raw)
	}
	if host == "" {
		host = parsed.Host
	}
	return httpProbeTarget{
		reqURL:     raw,
		isTLS:      strings.EqualFold(parsed.Scheme, "https"),
		host:       host,
		serverName: parsed.Hostname(),
	}, nil
}

// dialProbe 建立到目标 IP:Port 的 TCP 连接，供探测复用。
func dialProbe(ctx context.Context, opts HTTPingOptions, timeout time.Duration) (net.Conn, error) {
	dialer := opts.Dialer
	if dialer == nil {
		dialer = &Dialer{Timeout: timeout}
	}
	return dialer.DialContext(ctx, "tcp", net.JoinHostPort(opts.IP, strconv.Itoa(opts.Port)))
}

// newProbeTransport 构造复用既有连接的 HTTP transport。
//
// 通过固定 DialContext 返回已建立的 conn，避免 Transport 二次拨号；仅当判定
// 为 TLS 时注入 TLS 配置，未提供时以目标主机名调用 TLSConfig。
func newProbeTransport(conn net.Conn, target httpProbeTarget, opts HTTPingOptions) *http.Transport {
	transport := &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return conn, nil
		},
		DisableKeepAlives: true,
	}
	if target.isTLS {
		if opts.TLSConfig != nil {
			transport.TLSClientConfig = opts.TLSConfig
		} else {
			transport.TLSClientConfig = TLSConfig(target.serverName)
		}
	}
	return transport
}

// buildProbeRequest 构造 trace GET 请求。
func buildProbeRequest(ctx context.Context, target httpProbeTarget) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.reqURL, nil)
	if err != nil {
		// parseHTTPProbeTarget 已校验 URL 可解析、含 scheme 与主机名，正常路径
		// 下 NewRequestWithContext 不会失败；此处保留防御以应对未来改动。
		return nil, fmt.Errorf("netx: 构造探测请求失败: %w", err)
	}
	req.Host = target.host
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Close = true
	return req, nil
}

// probeResponse 是单次 HTTP 请求的原始结果。
type probeResponse struct {
	// ttfb 是从发起请求到收到响应头的耗时。
	ttfb time.Duration
	// statusCode 是 HTTP 状态码。
	statusCode int
	// body 是读取到的响应体（最多 4096 字节）。
	body string
}

// doProbeRequest 执行请求并读取有限 body，返回 TTFB、状态码与 body。
//
// 读取上限 4096 字节；Body.Close 的错误被忽略，避免因关闭失败把成功请求判为
// 失败。状态码是否可接受由调用方判定（HTTPing 与 FetchTrace 语义不同）。
func doProbeRequest(transport *http.Transport, timeout time.Duration, req *http.Request) (probeResponse, error) {
	client := &http.Client{Transport: transport, Timeout: timeout}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return probeResponse{}, err
	}
	ttfb := time.Since(start)
	defer func() { _ = resp.Body.Close() }()
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if readErr != nil {
		return probeResponse{}, fmt.Errorf("netx: 读取响应失败: %w", readErr)
	}
	return probeResponse{ttfb: ttfb, statusCode: resp.StatusCode, body: string(body)}, nil
}

// ParseTrace 解析 CF trace 响应。
//
// 按行解析 key=value（仅按第一个 "=" 切分），对 key/value 去空白；
// 忽略空行与不含 "=" 的行。返回非 nil 映射。
func ParseTrace(body string) map[string]string {
	result := make(map[string]string)
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) == 2 {
			result[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
		}
	}
	return result
}

// TraceDataCenter 从 trace 响应中取 colo 字段作为数据中心代码。
// colo 缺失或为空时返回 ("", false)。
func TraceDataCenter(body string) (string, bool) {
	colo := strings.TrimSpace(ParseTrace(body)["colo"])
	if colo == "" {
		return "", false
	}
	return colo, true
}
