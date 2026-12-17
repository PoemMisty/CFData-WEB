package reallink

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/model"
	"github.com/PoemMisty/CFData-WEB/internal/netx"
	"github.com/PoemMisty/CFData-WEB/internal/pool"
)

// 复验相关常量。失败原因沿用 legacy 的字符串，便于日志与统计对齐。
const (
	// DefaultThreads 是 Filter 未指定并发数（Options.Threads<=0）时的默认并发数。
	//
	// 固定为 10 对齐 V1：链路复验为真实 TCP/TLS/HTTP 探针，并发过高易触发上游
	// 429；CLI 与 WS 接入层也复用该值，不复用 cfg.NSB.Threads（默认 100）。
	DefaultThreads = 10
	// DefaultMaxConsecutiveRateLimited 是连续触发 429 限流的默认停止阈值。
	//
	// 取值 3 对齐 V1 官方测速“连续 3 次 429 停止”；Filter 的 Options 未设置或
	// <=0 时采用该值。导出供接入层在结果兼容判断时复用。
	DefaultMaxConsecutiveRateLimited = 3
	// defaultRateLimitBackoff 是单次 429（未达到停止阈值）后的默认退避时长。
	defaultRateLimitBackoff = time.Second
	// maxProbeBody 是探针响应体的读取上限；达到该值视为疑似非探针服务。
	maxProbeBody = 64 * 1024
	// probeMarker 是探针 JSON 的 probe 字段必须包含的标记。
	probeMarker = "cfdata"

	reasonTCPConnectFailed   = "tcp_connect_failed"
	reasonTLSSetupFailed     = "tls_setup_failed"
	reasonTLSHandshakeFailed = "tls_handshake_failed"
	reasonHTTPWriteFailed    = "http_write_failed"
	reasonHTTPReadFailed     = "http_read_failed"
	reasonHTTPBadStatus      = "http_bad_status"
	// reasonRateLimited 表示探针返回 HTTP 429（触发上游速率限制）。
	reasonRateLimited     = "rate_limited"
	reasonInvalidResponse = "invalid_response"
	// reasonCheckFailed 表示注入的 check 返回了非取消类错误（如参数非法）。
	reasonCheckFailed = "check_failed"
)

// ProbePayload 是链路探针返回的 JSON。
type ProbePayload struct {
	// Probe 是探针标记，需包含 "cfdata"。
	Probe string `json:"probe"`
	// IP 是探针观测到的出口 IP，必须是合法 IP。
	IP string `json:"ip"`
	// IPType 是探针上报的 IP 类型，本包不校验。
	IPType string `json:"ipType"`
}

// Failure 描述一次复验失败。
type Failure struct {
	// IP 是被复验的目标 IP。
	IP string
	// Port 是被复验的目标端口。
	Port int
	// Reason 是失败分类，取值为本包定义的 reason* 常量。
	Reason string
	// Detail 是便于诊断的补充信息。
	Detail string
}

// CountRateLimitedFailures 统计失败明细中 reason 为 rate_limited 的次数。
//
// 供 CLI 与 WS 接入层汇总安全限流计数时统一复用：当 Result.RateLimitCount 未覆盖
// 全部失败明细时，接入层取两者较大值，避免各层各自复制分类判断导致口径漂移。
// 空切片返回 0，不修改入参。
func CountRateLimitedFailures(failures []Failure) int {
	count := 0
	for _, failure := range failures {
		if failure.Reason == reasonRateLimited {
			count++
		}
	}
	return count
}

// Options 是链路复验参数。
type Options struct {
	// Host 是探针域名（SNI/Host），必填。
	Host string
	// Threads 是并发复验数；<=0 视为 DefaultThreads（10）。
	Threads int
	// Timeout 是 TCP 拨号超时；<=0 使用 model.DefaultTimeout(3s)。
	Timeout time.Duration
	// Deadline 是 TLS/HTTP 截止时间；<=0 使用 model.DefaultMaxDuration(5s)。
	Deadline time.Duration
	// Dialer 是可选的拨号器；nil 时使用带 Timeout、强制内置 DNS 的 netx.Dialer。
	Dialer *netx.Dialer
	// TLSConfig 是可选的 TLS 配置；nil 时使用 InsecureSkipVerify=true 且
	// ServerName=Host 的探针配置。提供时会克隆后补全空 ServerName，不修改入参。
	TLSConfig *tls.Config
	// OnProgress 是进度回调（done/total），由 pool 串行化。
	//
	// 与 OnFailure 分属不同锁或执行路径，彼此可能并发；实现需自行同步、快速
	// 返回，禁止在回调中反向调用 Filter。
	OnProgress func(done, total int)
	// OnFailure 是失败回调，在收集器锁内串行调用。
	//
	// 与 OnProgress 可能并发；实现需自行同步、快速返回，禁止反向调用 Filter。
	OnFailure func(Failure)
	// MaxConsecutiveRateLimited 是连续 429 达到即停止派发的阈值；<=0 使用
	// DefaultMaxConsecutiveRateLimited（3）。非 429 的成功或失败都会重置连续计数。
	MaxConsecutiveRateLimited int
	// RateLimitBackoff 是单次 429（尚未达到停止阈值）后的退避等待时长；<=0 使用
	// 默认 1s。等待感知 ctx 取消，取消后立即结束等待并由 Filter 返回 ctx.Err()。
	RateLimitBackoff time.Duration
	// check 仅用于同包测试注入；nil 时使用 Check。
	check func(ctx context.Context, ip string, port int, opts Options) (bool, Failure, error)
	// waitRateLimit 仅用于同包测试注入退避等待；nil 时使用 ctx 感知的真实等待。
	waitRateLimit func(ctx context.Context, d time.Duration) error
}

// Result 是复验结果。
//
// 正常完成时 Kept 与 Removed 覆盖全部输入且保持输入顺序，Failures 按完成顺序
// 排列。因连续 429 提前停止（RateLimited=true）时，只有实际执行的条目进入
// Kept/Removed/Failures，未派发或被内部取消中止的条目三者都不包含，调用方不得
// 用 Kept+Removed 推断已执行总数（可结合 RateLimitCount 与 Failures 统计）。
type Result struct {
	// Kept 是复验通过的记录，保持输入顺序。
	Kept []model.IPTestResult
	// Removed 是复验失败（已记录 Failure）的记录，保持输入顺序。
	Removed []model.IPTestResult
	// Failures 是失败明细，按完成顺序排列（并发下顺序不固定）。
	Failures []Failure
	// RateLimited 表示是否因连续 429 达到阈值而提前停止派发（父 ctx 未取消时）。
	RateLimited bool
	// RateLimitCount 是本次复验观测到的 429 失败总次数（含提前停止前已记录的）。
	RateLimitCount int
}

// Check 对单个 ip:port 执行真实 TCP+TLS+HTTP 探针，返回是否保留。
//
// 校验 Host 非空、端口 1..65535，非法时返回错误。拨号使用独立的
// context.WithTimeout(ctx, Timeout)，拨号结束即取消，不影响已建连接；TLS/HTTP
// 受 Deadline 约束。ctx 取消时返回 ctx.Err()（Failure 为零值）；其余失败通过
// Failure 返回，error 为 nil。HTTP 429 归类为 reasonRateLimited（detail 含
// status=429 与截断 body），其余非 2xx 为 reasonHTTPBadStatus。TLS 探针默认
// InsecureSkipVerify=true（探针语义）。
func Check(ctx context.Context, ip string, port int, opts Options) (bool, Failure, error) {
	host := strings.TrimSpace(opts.Host)
	if host == "" {
		return false, Failure{}, fmt.Errorf("reallink: 探针 Host 不能为空")
	}
	if !validPort(port) {
		return false, Failure{}, fmt.Errorf("reallink: 端口非法: %d", port)
	}
	timeout, deadline := probeDurations(opts)
	conn, err := dialProbe(ctx, opts, timeout, ip, port)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return false, Failure{}, ctxErr
		}
		return false, newFailure(ip, port, reasonTCPConnectFailed, err.Error()), nil
	}
	defer conn.Close()

	tlsConn := tls.Client(conn, probeTLSConfig(host, opts.TLSConfig))
	if err := tlsConn.SetDeadline(time.Now().Add(deadline)); err != nil {
		return false, newFailure(ip, port, reasonTLSSetupFailed, err.Error()), nil
	}
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return probeFailure(ctx, ip, port, reasonTLSHandshakeFailed, err)
	}
	if _, err := tlsConn.Write([]byte(probeRequest(host))); err != nil {
		return probeFailure(ctx, ip, port, reasonHTTPWriteFailed, err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
	if err != nil {
		return probeFailure(ctx, ip, port, reasonHTTPReadFailed, err)
	}
	defer resp.Body.Close()
	return evaluateProbeResponse(ctx, resp, ip, port)
}

// Filter 并发复验 results（默认并发 10）。
//
// 限流语义：探针返回 429 记为 reasonRateLimited；连续限流达到阈值（默认 3）时
// 取消内部派发 ctx（不取消父 ctx），返回 RateLimited=true、RateLimitCount 为观测到
// 的 429 总数，且父 ctx 未取消时 error 为 nil（提前停止不是错误）。未达阈值时对
// 单次 429 按 RateLimitBackoff（默认 1s）退避后继续；非 429 的成功/失败（含
// check_failed）重置连续计数。
//
// 返回约定：
//   - 父 ctx 取消优先：按 legacy 语义返回 Kept=全部输入与 ctx.Err()；
//   - 连续限流提前停止：返回已执行部分的 Kept/Removed/Failures 与 RateLimited/
//     RateLimitCount；未执行/被内部取消中止的条目不进入 Kept/Removed/Failures；
//   - 其余情况：正常返回 Kept/Removed/Failures 与 pool 的运行错误（如 panic）。
//
// 空输入返回空 Result 与 nil。注入的 check 返回非取消类错误时记为该条
// check_failed。所有状态都在本次调用的收集器锁内维护，无全局可变状态。
func Filter(ctx context.Context, results []model.IPTestResult, opts Options) (Result, error) {
	if len(results) == 0 {
		return Result{}, nil
	}
	threads := opts.Threads
	if threads <= 0 {
		threads = DefaultThreads
	}
	check := opts.check
	if check == nil {
		check = Check
	}
	cfg := rateLimitConfigFrom(opts)
	dispatchCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	tracker := &filterTracker{
		kept:    make([]bool, len(results)),
		removed: make([]bool, len(results)),
	}
	task := func(taskCtx context.Context, idx int) {
		tracker.runOne(taskCtx, idx, results[idx], check, opts, cfg, cancel)
	}
	err := pool.Run(dispatchCtx, len(results), threads, opts.OnProgress, task)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return Result{Kept: append([]model.IPTestResult(nil), results...)}, ctxErr
	}
	res := tracker.snapshot(results)
	if res.RateLimited {
		// 内部取消会让 pool 返回 context.Canceled；这只表示我们主动停止派发，
		// 不是错误。若同时发生任务 panic，则保留 panic 错误以便上层感知。
		if errors.Is(err, context.Canceled) {
			err = nil
		}
	}
	return res, err
}

// rateLimitConfig 聚合本次 Filter 的连续限流阈值与退避设置。
type rateLimitConfig struct {
	// threshold 是连续 429 停止阈值（恒 >0）。
	threshold int
	// backoff 是单次 429 后的退避时长（恒 >0）。
	backoff time.Duration
	// wait 是 ctx 感知的退避等待实现（恒非 nil）。
	wait func(ctx context.Context, d time.Duration) error
}

// rateLimitConfigFrom 从 Options 解析限流配置并回退到零值安全默认值。
func rateLimitConfigFrom(opts Options) rateLimitConfig {
	threshold := opts.MaxConsecutiveRateLimited
	if threshold <= 0 {
		threshold = DefaultMaxConsecutiveRateLimited
	}
	backoff := opts.RateLimitBackoff
	if backoff <= 0 {
		backoff = defaultRateLimitBackoff
	}
	wait := opts.waitRateLimit
	if wait == nil {
		wait = waitRateLimitBackoff
	}
	return rateLimitConfig{threshold: threshold, backoff: backoff, wait: wait}
}

// filterTracker 保存单次 Filter 调用内的收集器状态，所有字段由 mu 保护。
type filterTracker struct {
	// mu 串行化结果收集、OnFailure 回调与连续限流状态更新。
	mu sync.Mutex
	// kept 标记已成功复验并通过的输入索引。
	kept []bool
	// removed 标记已记录失败（Failure）的输入索引；未执行/中止项保持 false。
	removed []bool
	// failures 是失败明细，按完成顺序追加。
	failures []Failure
	// consecutiveRateLimited 是当前连续 429 次数；非 429 结果重置为 0。
	consecutiveRateLimited int
	// rateLimitCount 是本次观测到的 429 总次数。
	rateLimitCount int
	// rateLimited 表示已触发连续限流停止（仅首次触发时置 true）。
	rateLimited bool
}

// runOne 执行单个条目的复验、更新收集器状态并在需要时退避。
//
// 归并顺序以完成顺序为准：在 mu 内记录结果与连续限流计数，命中阈值时在锁外
// 调用 cancel 取消内部派发 ctx；未命中阈值的单次 429 在锁外按 backoff 等待，
// 避免持锁阻塞其他 worker。taskCtx 已取消时直接跳过，不把内部中止记作失败。
func (t *filterTracker) runOne(
	taskCtx context.Context,
	idx int,
	item model.IPTestResult,
	check func(context.Context, string, int, Options) (bool, Failure, error),
	opts Options,
	cfg rateLimitConfig,
	cancel context.CancelFunc,
) {
	if taskCtx.Err() != nil {
		return
	}
	ok, failure, checkErr := check(taskCtx, item.IP, item.Port, opts)
	if checkErr != nil {
		if taskCtx.Err() != nil {
			return
		}
		failure = Failure{IP: item.IP, Port: item.Port, Reason: reasonCheckFailed, Detail: checkErr.Error()}
	}
	stop, backoff := t.record(idx, ok, failure, opts.OnFailure, cfg.threshold)
	if stop {
		cancel()
	}
	if backoff {
		_ = cfg.wait(taskCtx, cfg.backoff)
	}
}

// record 在锁内记录单条结果并更新连续限流状态。
//
// 返回值 stop 表示首次命中阈值、调用方需取消内部 ctx；backoff 表示本次为非触发
// 状态的单次 429、调用方需在锁外退避。OnFailure 仍在锁内串行回调，保持既有契约。
func (t *filterTracker) record(
	idx int,
	ok bool,
	failure Failure,
	onFailure func(Failure),
	threshold int,
) (stop, backoff bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if ok {
		t.kept[idx] = true
		t.consecutiveRateLimited = 0
		return false, false
	}
	t.removed[idx] = true
	isRateLimited := failure.Reason == reasonRateLimited
	if isRateLimited {
		t.rateLimitCount++
		t.consecutiveRateLimited++
		if t.consecutiveRateLimited >= threshold && !t.rateLimited {
			t.rateLimited = true
			stop = true
		}
	} else {
		t.consecutiveRateLimited = 0
	}
	t.failures = append(t.failures, failure)
	if onFailure != nil {
		onFailure(failure)
	}
	return stop, isRateLimited && !t.rateLimited
}

// snapshot 在 pool 结束后按输入顺序汇总 Kept/Removed 与限流统计。
func (t *filterTracker) snapshot(results []model.IPTestResult) Result {
	t.mu.Lock()
	defer t.mu.Unlock()
	kept := make([]model.IPTestResult, 0, len(results))
	removed := make([]model.IPTestResult, 0, len(results))
	for i, res := range results {
		if t.kept[i] {
			kept = append(kept, res)
			continue
		}
		if t.removed[i] {
			removed = append(removed, res)
		}
	}
	return Result{
		Kept:           kept,
		Removed:        removed,
		Failures:       t.failures,
		RateLimited:    t.rateLimited,
		RateLimitCount: t.rateLimitCount,
	}
}

// probeDurations 解析拨号超时与 TLS/HTTP 截止时间。
func probeDurations(opts Options) (time.Duration, time.Duration) {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = model.DefaultTimeout
	}
	deadline := opts.Deadline
	if deadline <= 0 {
		deadline = model.DefaultMaxDuration
	}
	return timeout, deadline
}

// dialProbe 在独立超时上下文中拨号，拨号结束即取消（不影响已建连接）。
func dialProbe(ctx context.Context, opts Options, timeout time.Duration, ip string, port int) (net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	if opts.Dialer != nil {
		return opts.Dialer.DialContext(dialCtx, "tcp", addr)
	}
	dialer := &netx.Dialer{Timeout: timeout}
	return dialer.DialContext(dialCtx, "tcp", addr)
}

// probeTLSConfig 返回探针 TLS 配置。
//
// nil 时构造 InsecureSkipVerify=true、ServerName=host 的配置；非 nil 时克隆后
// 补全空 ServerName，避免修改调用方配置。
func probeTLSConfig(host string, cfg *tls.Config) *tls.Config {
	if cfg == nil {
		return &tls.Config{ServerName: host, InsecureSkipVerify: true}
	}
	clone := cfg.Clone()
	if clone.ServerName == "" {
		clone.ServerName = host
	}
	return clone
}

// probeRequest 构造探针原始 HTTP 请求。
func probeRequest(host string) string {
	return "GET / HTTP/1.1\r\nHost: " + host +
		"\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
}

// probeFailure 把操作错误转为 probe 失败；ctx 已取消时优先返回 ctx.Err()。
func probeFailure(ctx context.Context, ip string, port int, reason string, err error) (bool, Failure, error) {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return false, Failure{}, ctxErr
	}
	return false, newFailure(ip, port, reason, err.Error()), nil
}

// evaluateProbeResponse 按状态码、响应体与探针 JSON 判定是否保留。
//
// 429 单独归类为 reasonRateLimited（detail 含 status=429 与截断 body），其它
// 非 2xx 仍为 http_bad_status。ctx 取消优先：读取 body 后以及每个失败/成功返回
// 前都会返回 ctx.Err()（ok=false、Failure 零值），通过 defer 覆盖全部返回路径。
func evaluateProbeResponse(ctx context.Context, resp *http.Response, ip string, port int) (ok bool, failure Failure, err error) {
	defer func() {
		if ctxErr := ctx.Err(); ctxErr != nil {
			ok, failure, err = false, Failure{}, ctxErr
		}
	}()
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxProbeBody))
	if ctxErr := ctx.Err(); ctxErr != nil {
		return false, Failure{}, ctxErr
	}
	if readErr != nil && len(body) == 0 {
		return false, newFailure(ip, port, reasonHTTPReadFailed, readErr.Error()), nil
	}
	if resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices {
		return validateProbeBody(resp.StatusCode, body, ip, port)
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		detail := fmt.Sprintf("status=%d, body=%s", resp.StatusCode, truncateDetail(string(body)))
		return false, newFailure(ip, port, reasonRateLimited, detail), nil
	}
	detail := fmt.Sprintf("status=%d, body=%s", resp.StatusCode, truncateDetail(string(body)))
	return false, newFailure(ip, port, reasonHTTPBadStatus, detail), nil
}

// validateProbeBody 校验 2xx 响应体是否为合法探针 JSON。
func validateProbeBody(statusCode int, body []byte, ip string, port int) (bool, Failure, error) {
	if len(body) >= maxProbeBody {
		detail := fmt.Sprintf("status=%d, 响应体超过截断阈值，疑似非探针服务", statusCode)
		return false, newFailure(ip, port, reasonInvalidResponse, detail), nil
	}
	var payload ProbePayload
	if err := json.Unmarshal(body, &payload); err != nil {
		detail := fmt.Sprintf("status=%d, body=%s", statusCode, truncateDetail(string(body)))
		return false, newFailure(ip, port, reasonInvalidResponse, detail), nil
	}
	if !strings.Contains(strings.TrimSpace(payload.Probe), probeMarker) {
		return false, newFailure(ip, port, reasonInvalidResponse, "探针响应缺少目标标记"), nil
	}
	if net.ParseIP(strings.TrimSpace(payload.IP)) == nil {
		return false, newFailure(ip, port, reasonInvalidResponse, "探针响应缺少有效出口 IP"), nil
	}
	return true, Failure{}, nil
}

// newFailure 构造失败记录。
func newFailure(ip string, port int, reason, detail string) Failure {
	return Failure{IP: ip, Port: port, Reason: reason, Detail: detail}
}

// validPort 判断端口是否在 1..65535。
func validPort(port int) bool {
	return port >= 1 && port <= 65535
}

// truncateDetail 压缩空白并截断过长的响应体，避免日志膨胀。
func truncateDetail(text string) string {
	text = strings.Join(strings.Fields(text), " ")
	runes := []rune(text)
	if len(runes) > 120 {
		return string(runes[:120])
	}
	return text
}

// waitRateLimitBackoff 等待限流退避时长；ctx 取消时立即返回 ctx.Err()。
func waitRateLimitBackoff(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
