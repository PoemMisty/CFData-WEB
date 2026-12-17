package reallink

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/model"
)

// newTLSPort 启动自签证书 TLS 服务器并返回其端口。
func newTLSPort(t *testing.T, handler http.HandlerFunc) int {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("解析测试服务器 URL 失败: %v", err)
	}
	port, err := strconv.Atoi(parsed.Port())
	if err != nil {
		t.Fatalf("解析测试服务器端口失败: %v", err)
	}
	return port
}

// startPlainTCPServer 启动一个收到连接即关闭的明文 TCP 服务器，用于触发 TLS
// 握手失败。
func startPlainTCPServer(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听明文端口失败: %v", err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port
}

// unusedPort 返回一个刚释放的本地端口，用于模拟连接失败。
func unusedPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("获取空闲端口失败: %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	return port
}

// TestCheckSuccess 验证合法探针响应被保留。
func TestCheckSuccess(t *testing.T) {
	port := newTLSPort(t, func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"probe":"cfdata-v1","ip":"203.0.113.7","ipType":"IPv4"}`)
	})
	ok, failure, err := Check(context.Background(), "127.0.0.1", port, Options{Host: "probe.example"})
	if err != nil {
		t.Fatalf("Check 失败: %v", err)
	}
	if !ok {
		t.Fatalf("应保留，实际 failure=%+v", failure)
	}
	if failure != (Failure{}) {
		t.Fatalf("成功时 Failure 应为零值，实际 %+v", failure)
	}
}

// TestCheckRateLimitedClassification 验证 429 单独归类为 rate_limited，detail 含
// status=429 与截断 body，且不影响其它非 2xx 的 http_bad_status 分类。
func TestCheckRateLimitedClassification(t *testing.T) {
	port := newTLSPort(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		io.WriteString(w, "too many requests from secret.example")
	})
	ok, failure, err := Check(context.Background(), "127.0.0.1", port, Options{Host: "probe.example"})
	if err != nil {
		t.Fatalf("Check 失败: %v", err)
	}
	if ok || failure.Reason != reasonRateLimited {
		t.Fatalf("ok=%v failure=%+v, want rate_limited", ok, failure)
	}
	if !strings.Contains(failure.Detail, "status=429") || !strings.Contains(failure.Detail, "too many requests") {
		t.Fatalf("429 detail 应含 status 与 body: %q", failure.Detail)
	}
}

// TestCheckFailureReasons 覆盖非 2xx、非 JSON、缺标记与非法 IP。
func TestCheckFailureReasons(t *testing.T) {
	tests := []struct {
		name    string
		handler http.HandlerFunc
		reason  string
	}{
		{
			name: "非 2xx",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusServiceUnavailable)
				io.WriteString(w, "busy")
			},
			reason: reasonHTTPBadStatus,
		},
		{
			name: "非 JSON",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				io.WriteString(w, "not-json")
			},
			reason: reasonInvalidResponse,
		},
		{
			name: "probe 缺标记",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				io.WriteString(w, `{"probe":"other","ip":"1.2.3.4"}`)
			},
			reason: reasonInvalidResponse,
		},
		{
			name: "IP 非法",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				io.WriteString(w, `{"probe":"cfdata","ip":"not-an-ip"}`)
			},
			reason: reasonInvalidResponse,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			port := newTLSPort(t, tt.handler)
			ok, failure, err := Check(context.Background(), "127.0.0.1", port, Options{Host: "probe.example"})
			if err != nil {
				t.Fatalf("Check 失败: %v", err)
			}
			if ok {
				t.Fatal("应被剔除")
			}
			if failure.Reason != tt.reason {
				t.Fatalf("Reason = %q, want %q (detail=%q)", failure.Reason, tt.reason, failure.Detail)
			}
			if failure.IP != "127.0.0.1" || failure.Port != port {
				t.Fatalf("失败记录端点错误: %+v", failure)
			}
		})
	}
}

// TestCheckTLSHandshakeFailed 验证明文服务器导致 tls_handshake_failed。
func TestCheckTLSHandshakeFailed(t *testing.T) {
	port := startPlainTCPServer(t)
	ok, failure, err := Check(context.Background(), "127.0.0.1", port, Options{Host: "probe.example", Deadline: time.Second})
	if err != nil {
		t.Fatalf("Check 失败: %v", err)
	}
	if ok || failure.Reason != reasonTLSHandshakeFailed {
		t.Fatalf("ok=%v failure=%+v, want tls_handshake_failed", ok, failure)
	}
}

// TestCheckConnectFailed 验证关闭端口导致 tcp_connect_failed。
func TestCheckConnectFailed(t *testing.T) {
	port := unusedPort(t)
	ok, failure, err := Check(context.Background(), "127.0.0.1", port, Options{Host: "probe.example", Timeout: time.Second})
	if err != nil {
		t.Fatalf("Check 失败: %v", err)
	}
	if ok || failure.Reason != reasonTCPConnectFailed {
		t.Fatalf("ok=%v failure=%+v, want tcp_connect_failed", ok, failure)
	}
}

// TestCheckCancel 验证 ctx 取消返回 ctx.Err()。
func TestCheckCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := Check(ctx, "127.0.0.1", 1, Options{Host: "probe.example"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("错误 = %v, want context.Canceled", err)
	}
}

// TestCheckValidation 验证 Host 与端口校验。
func TestCheckValidation(t *testing.T) {
	if _, _, err := Check(context.Background(), "1.2.3.4", 443, Options{}); err == nil {
		t.Fatal("空 Host 应返回错误")
	}
	for _, port := range []int{0, -1, 65536} {
		if _, _, err := Check(context.Background(), "1.2.3.4", port, Options{Host: "probe.example"}); err == nil {
			t.Fatalf("端口 %d 应返回错误", port)
		}
	}
}

// TestCheckTLSConfigInjected 验证注入 TLSConfig 被采用且不被修改。
//
// 注入的 VerifyPeerCertificate 故意返回错误：若使用注入配置则握手失败；若被
// 默认配置覆盖则会成功，从而能区分两者。
func TestCheckTLSConfigInjected(t *testing.T) {
	port := newTLSPort(t, func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"probe":"cfdata","ip":"1.2.3.4"}`)
	})
	cfg := &tls.Config{
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func([][]byte, [][]*x509.Certificate) error {
			return errors.New("injected")
		},
	}
	ok, failure, err := Check(context.Background(), "127.0.0.1", port, Options{Host: "probe.example", TLSConfig: cfg})
	if err != nil {
		t.Fatalf("Check 失败: %v", err)
	}
	if ok || failure.Reason != reasonTLSHandshakeFailed {
		t.Fatalf("ok=%v failure=%+v, want tls_handshake_failed", ok, failure)
	}
	if cfg.ServerName != "" {
		t.Fatalf("调用方 TLSConfig 被修改: ServerName=%q", cfg.ServerName)
	}
}

// filterIPs 提取结果 IP 列表。
func filterIPs(results []model.IPTestResult) []string {
	out := make([]string, len(results))
	for i, res := range results {
		out[i] = res.IP
	}
	return out
}

// TestFilterMixed 验证 Kept/Removed 顺序、Failures、OnFailure 与 OnProgress 终值。
func TestFilterMixed(t *testing.T) {
	results := []model.IPTestResult{
		{IP: "1.1.1.1", Port: 443},
		{IP: "2.2.2.2", Port: 443},
		{IP: "3.3.3.3", Port: 8443},
		{IP: "4.4.4.4", Port: 443},
	}
	keepSet := map[string]bool{"1.1.1.1": true, "3.3.3.3": true}
	check := func(_ context.Context, ip string, port int, _ Options) (bool, Failure, error) {
		if keepSet[ip] {
			return true, Failure{}, nil
		}
		return false, Failure{IP: ip, Port: port, Reason: reasonInvalidResponse, Detail: "bad"}, nil
	}
	var (
		progressMu    sync.Mutex
		progressCount int
		lastDone      int
		lastTotal     int
		failureMu     sync.Mutex
		failureCount  int
	)
	res, err := Filter(context.Background(), results, Options{
		Host:    "probe.example",
		Threads: 2,
		check:   check,
		OnProgress: func(done, total int) {
			progressMu.Lock()
			progressCount++
			lastDone, lastTotal = done, total
			progressMu.Unlock()
		},
		OnFailure: func(Failure) {
			failureMu.Lock()
			failureCount++
			failureMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("Filter 失败: %v", err)
	}
	if got := filterIPs(res.Kept); !reflect.DeepEqual(got, []string{"1.1.1.1", "3.3.3.3"}) {
		t.Fatalf("Kept = %v", got)
	}
	if got := filterIPs(res.Removed); !reflect.DeepEqual(got, []string{"2.2.2.2", "4.4.4.4"}) {
		t.Fatalf("Removed = %v", got)
	}
	if len(res.Failures) != 2 {
		t.Fatalf("Failures = %d, want 2", len(res.Failures))
	}
	for _, failure := range res.Failures {
		if failure.Reason != reasonInvalidResponse {
			t.Fatalf("Failure reason = %q", failure.Reason)
		}
	}
	progressMu.Lock()
	if progressCount != len(results) || lastDone != len(results) || lastTotal != len(results) {
		t.Fatalf("进度异常: count=%d done=%d total=%d", progressCount, lastDone, lastTotal)
	}
	progressMu.Unlock()
	failureMu.Lock()
	defer failureMu.Unlock()
	if failureCount != 2 {
		t.Fatalf("OnFailure 次数 = %d, want 2", failureCount)
	}
}

// TestFilterCancel 验证取消时保留全部结果并返回 ctx.Err()。
func TestFilterCancel(t *testing.T) {
	results := []model.IPTestResult{
		{IP: "1.1.1.1", Port: 443},
		{IP: "2.2.2.2", Port: 443},
		{IP: "3.3.3.3", Port: 443},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	check := func(context.Context, string, int, Options) (bool, Failure, error) {
		return true, Failure{}, nil
	}
	res, err := Filter(ctx, results, Options{
		Host:    "probe.example",
		Threads: 1,
		check:   check,
		OnProgress: func(done, _ int) {
			if done == 1 {
				cancel()
			}
		},
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("错误 = %v, want context.Canceled", err)
	}
	if !reflect.DeepEqual(res.Kept, results) {
		t.Fatalf("取消后应保留全部结果，Kept=%v", filterIPs(res.Kept))
	}
	if len(res.Removed) != 0 || len(res.Failures) != 0 {
		t.Fatalf("取消时不应返回 Removed/Failures: %+v", res)
	}
}

// TestFilterEmpty 验证空输入返回空结果与 nil。
func TestFilterEmpty(t *testing.T) {
	res, err := Filter(context.Background(), nil, Options{})
	if err != nil {
		t.Fatalf("空输入应返回 nil 错误: %v", err)
	}
	if len(res.Kept) != 0 || len(res.Removed) != 0 || len(res.Failures) != 0 {
		t.Fatalf("空输入结果异常: %+v", res)
	}
}

// TestFilterRateLimitBackoffAndContinue 验证单次 429 未达阈值时按配置退避后继续，
// 且非 429 结果重置连续计数、未触发提前停止。
func TestFilterRateLimitBackoffAndContinue(t *testing.T) {
	results := []model.IPTestResult{
		{IP: "1.1.1.1", Port: 443},
		{IP: "2.2.2.2", Port: 443},
	}
	var (
		mu         sync.Mutex
		sequence   []string
		checkCalls int
		waits      []time.Duration
	)
	check := func(_ context.Context, ip string, port int, _ Options) (bool, Failure, error) {
		mu.Lock()
		checkCalls++
		sequence = append(sequence, "check:"+ip)
		mu.Unlock()
		if ip == "1.1.1.1" {
			return false, Failure{IP: ip, Port: port, Reason: reasonRateLimited, Detail: "status=429"}, nil
		}
		return true, Failure{}, nil
	}
	res, err := Filter(context.Background(), results, Options{
		Host:                      "probe.example",
		Threads:                   1,
		MaxConsecutiveRateLimited: 3,
		RateLimitBackoff:          25 * time.Millisecond,
		check:                     check,
		waitRateLimit: func(_ context.Context, d time.Duration) error {
			mu.Lock()
			sequence = append(sequence, "wait")
			waits = append(waits, d)
			mu.Unlock()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("Filter 失败: %v", err)
	}
	if res.RateLimited || res.RateLimitCount != 1 {
		t.Fatalf("单次 429 不应触发提前停止: RateLimited=%v RateLimitCount=%d", res.RateLimited, res.RateLimitCount)
	}
	if got := filterIPs(res.Kept); !reflect.DeepEqual(got, []string{"2.2.2.2"}) {
		t.Fatalf("Kept = %v", got)
	}
	if got := filterIPs(res.Removed); !reflect.DeepEqual(got, []string{"1.1.1.1"}) {
		t.Fatalf("Removed = %v", got)
	}
	if len(res.Failures) != 1 || res.Failures[0].Reason != reasonRateLimited {
		t.Fatalf("Failures 异常: %+v", res.Failures)
	}
	mu.Lock()
	defer mu.Unlock()
	if checkCalls != 2 {
		t.Fatalf("check 调用次数 = %d，期望 2", checkCalls)
	}
	if len(waits) != 1 || waits[0] != 25*time.Millisecond {
		t.Fatalf("退避调用异常: %v", waits)
	}
	wantSeq := []string{"check:1.1.1.1", "wait", "check:2.2.2.2"}
	if !reflect.DeepEqual(sequence, wantSeq) {
		t.Fatalf("调用顺序 = %v，期望 %v", sequence, wantSeq)
	}
}

// TestFilterRateLimitConsecutiveStops 验证连续 3 次 429 命中阈值后提前停止派发：
// 不再执行后续条目、返回 nil error 与 RateLimited=true/RateLimitCount=3，未执行项
// 不进入 Kept/Removed/Failures。
func TestFilterRateLimitConsecutiveStops(t *testing.T) {
	results := make([]model.IPTestResult, 10)
	for i := range results {
		results[i] = model.IPTestResult{IP: "10.0.0." + strconv.Itoa(i+1), Port: 443}
	}
	var (
		mu         sync.Mutex
		checkCalls int
		waitCalls  int
	)
	check := func(_ context.Context, ip string, port int, _ Options) (bool, Failure, error) {
		mu.Lock()
		checkCalls++
		mu.Unlock()
		return false, Failure{IP: ip, Port: port, Reason: reasonRateLimited, Detail: "status=429"}, nil
	}
	res, err := Filter(context.Background(), results, Options{
		Host:                      "probe.example",
		Threads:                   1,
		MaxConsecutiveRateLimited: 3,
		RateLimitBackoff:          time.Second,
		check:                     check,
		waitRateLimit: func(context.Context, time.Duration) error {
			mu.Lock()
			waitCalls++
			mu.Unlock()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("提前停止应返回 nil error: %v", err)
	}
	if !res.RateLimited || res.RateLimitCount != 3 {
		t.Fatalf("RateLimited=%v RateLimitCount=%d，期望 true/3", res.RateLimited, res.RateLimitCount)
	}
	if len(res.Kept) != 0 || len(res.Removed) != 3 || len(res.Failures) != 3 {
		t.Fatalf("提前停止结果异常: kept=%d removed=%d failures=%d", len(res.Kept), len(res.Removed), len(res.Failures))
	}
	for _, failure := range res.Failures {
		if failure.Reason != reasonRateLimited {
			t.Fatalf("Failure reason = %q", failure.Reason)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if checkCalls != 3 {
		t.Fatalf("check 调用次数 = %d，期望仅 3（命中阈值后不再派发）", checkCalls)
	}
	if waitCalls != 2 {
		t.Fatalf("退避调用次数 = %d，期望 2（第 3 次命中阈值不等待）", waitCalls)
	}
}

// TestFilterRateLimitNon429ResetsConsecutive 验证非 429 失败会重置连续限流计数：
// 累计 3 次 429 但未连续 3 次时不得触发提前停止。
func TestFilterRateLimitNon429ResetsConsecutive(t *testing.T) {
	results := []model.IPTestResult{
		{IP: "1.1.1.1", Port: 443},
		{IP: "2.2.2.2", Port: 443},
		{IP: "3.3.3.3", Port: 443},
		{IP: "4.4.4.4", Port: 443},
		{IP: "5.5.5.5", Port: 443},
	}
	reasons := map[string]string{
		"1.1.1.1": reasonRateLimited,
		"2.2.2.2": reasonHTTPBadStatus,
		"3.3.3.3": reasonRateLimited,
		"4.4.4.4": reasonRateLimited,
	}
	check := func(_ context.Context, ip string, port int, _ Options) (bool, Failure, error) {
		if reason, ok := reasons[ip]; ok {
			return false, Failure{IP: ip, Port: port, Reason: reason, Detail: "x"}, nil
		}
		return true, Failure{}, nil
	}
	res, err := Filter(context.Background(), results, Options{
		Host:                      "probe.example",
		Threads:                   1,
		MaxConsecutiveRateLimited: 3,
		check:                     check,
		waitRateLimit:             func(context.Context, time.Duration) error { return nil },
	})
	if err != nil {
		t.Fatalf("Filter 失败: %v", err)
	}
	if res.RateLimited {
		t.Fatal("非连续 429 不应触发提前停止")
	}
	if res.RateLimitCount != 3 {
		t.Fatalf("RateLimitCount = %d，期望 3", res.RateLimitCount)
	}
	if got := filterIPs(res.Kept); !reflect.DeepEqual(got, []string{"5.5.5.5"}) {
		t.Fatalf("Kept = %v", got)
	}
	if len(res.Removed) != 4 || len(res.Failures) != 4 {
		t.Fatalf("划分异常: removed=%d failures=%d", len(res.Removed), len(res.Failures))
	}
}

// TestFilterRateLimitBackoffCancel 验证退避期间父 ctx 取消立即返回 ctx.Err()，
// 且按 legacy 取消语义保留全部输入、不再派发后续条目。
func TestFilterRateLimitBackoffCancel(t *testing.T) {
	results := []model.IPTestResult{
		{IP: "1.1.1.1", Port: 443},
		{IP: "2.2.2.2", Port: 443},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan struct{})
	var (
		mu         sync.Mutex
		checkCalls int
	)
	check := func(_ context.Context, ip string, port int, _ Options) (bool, Failure, error) {
		mu.Lock()
		checkCalls++
		mu.Unlock()
		close(started)
		return false, Failure{IP: ip, Port: port, Reason: reasonRateLimited, Detail: "status=429"}, nil
	}
	done := make(chan error, 1)
	var res Result
	go func() {
		var err error
		res, err = Filter(ctx, results, Options{
			Host:                      "probe.example",
			Threads:                   1,
			MaxConsecutiveRateLimited: 3,
			RateLimitBackoff:          5 * time.Second,
			check:                     check,
		})
		done <- err
	}()
	<-started
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("错误 = %v，期望 context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("退避期间取消应立即使 Filter 返回")
	}
	if !reflect.DeepEqual(res.Kept, results) {
		t.Fatalf("取消后应保留全部输入，Kept=%v", filterIPs(res.Kept))
	}
	mu.Lock()
	defer mu.Unlock()
	if checkCalls != 1 {
		t.Fatalf("check 调用次数 = %d，期望 1", checkCalls)
	}
}

// TestFilterRateLimitConcurrentSafety 以并发 worker 覆盖限流提前停止路径，
// 验证 -race 下无数据竞争且统计一致。
func TestFilterRateLimitConcurrentSafety(t *testing.T) {
	results := make([]model.IPTestResult, 40)
	for i := range results {
		results[i] = model.IPTestResult{IP: "10.0.1." + strconv.Itoa(i+1), Port: 443}
	}
	var (
		mu              sync.Mutex
		failureCallback int
	)
	res, err := Filter(context.Background(), results, Options{
		Host:                      "probe.example",
		Threads:                   8,
		MaxConsecutiveRateLimited: 3,
		RateLimitBackoff:          time.Millisecond,
		check: func(_ context.Context, ip string, port int, _ Options) (bool, Failure, error) {
			return false, Failure{IP: ip, Port: port, Reason: reasonRateLimited, Detail: "status=429"}, nil
		},
		OnFailure: func(Failure) {
			mu.Lock()
			failureCallback++
			mu.Unlock()
		},
		waitRateLimit: func(context.Context, time.Duration) error { return nil },
	})
	if err != nil {
		t.Fatalf("并发限流提前停止应返回 nil error: %v", err)
	}
	if !res.RateLimited {
		t.Fatal("RateLimited 应为 true")
	}
	if res.RateLimitCount < DefaultMaxConsecutiveRateLimited {
		t.Fatalf("RateLimitCount = %d，期望 >= %d", res.RateLimitCount, DefaultMaxConsecutiveRateLimited)
	}
	if len(res.Kept) != 0 || len(res.Removed) != len(res.Failures) {
		t.Fatalf("结果统计不一致: kept=%d removed=%d failures=%d", len(res.Kept), len(res.Removed), len(res.Failures))
	}
	if len(res.Kept)+len(res.Removed) > len(results) {
		t.Fatalf("已执行数超过输入总数: %d > %d", len(res.Kept)+len(res.Removed), len(results))
	}
	for _, failure := range res.Failures {
		if failure.Reason != reasonRateLimited {
			t.Fatalf("Failure reason = %q", failure.Reason)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if failureCallback != len(res.Failures) {
		t.Fatalf("OnFailure 次数 = %d，期望 %d", failureCallback, len(res.Failures))
	}
}

// TestFilterThreadsBoundary 验证默认并发与边界值均可正常完成。
func TestFilterThreadsBoundary(t *testing.T) {
	results := []model.IPTestResult{
		{IP: "1.1.1.1", Port: 443},
		{IP: "2.2.2.2", Port: 443},
	}
	check := func(context.Context, string, int, Options) (bool, Failure, error) {
		return true, Failure{}, nil
	}
	for _, threads := range []int{0, -5, 1, 100} {
		res, err := Filter(context.Background(), results, Options{Host: "probe.example", Threads: threads, check: check})
		if err != nil || len(res.Kept) != len(results) {
			t.Fatalf("threads=%d 结果异常: res=%+v err=%v", threads, res, err)
		}
	}
}

// TestFilterCheckError 验证注入 check 的非取消错误记为 check_failed。
func TestFilterCheckError(t *testing.T) {
	results := []model.IPTestResult{
		{IP: "1.1.1.1", Port: 443},
		{IP: "2.2.2.2", Port: 443},
	}
	check := func(_ context.Context, ip string, _ int, _ Options) (bool, Failure, error) {
		if ip == "2.2.2.2" {
			return false, Failure{}, errors.New("bad config")
		}
		return true, Failure{}, nil
	}
	res, err := Filter(context.Background(), results, Options{Host: "probe.example", Threads: 1, check: check})
	if err != nil {
		t.Fatalf("Filter 失败: %v", err)
	}
	if len(res.Kept) != 1 || len(res.Removed) != 1 {
		t.Fatalf("划分异常: %+v", res)
	}
	if len(res.Failures) != 1 || res.Failures[0].Reason != reasonCheckFailed {
		t.Fatalf("Failures 异常: %+v", res.Failures)
	}
}

// jsonOfSize 构造恰好 size 字节、且 probe/ip 均合法的 JSON。
func jsonOfSize(size int) []byte {
	prefix := `{"probe":"cfdata","ip":"1.2.3.4","pad":"`
	suffix := `"}`
	padding := size - len(prefix) - len(suffix)
	if padding < 0 {
		panic("jsonOfSize: size 过小")
	}
	return []byte(prefix + strings.Repeat("a", padding) + suffix)
}

// TestCheckBodySizeBoundary 验证 64KiB 体积守卫的上下界。
//
// 65536 与 70000 字节均为“合法 JSON”：若守卫缺失或把 >= 写成 >，它们会被 JSON
// 成功解析并保留，从而让用例翻红。
func TestCheckBodySizeBoundary(t *testing.T) {
	tests := []struct {
		name string
		size int
		keep bool
	}{
		{name: "65535 字节合法 JSON 保留", size: maxProbeBody - 1, keep: true},
		{name: "恰好 65536 字节合法 JSON 剔除", size: maxProbeBody, keep: false},
		{name: "70000 字节合法 JSON 剔除", size: 70000, keep: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := jsonOfSize(tt.size)
			port := newTLSPort(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Write(body)
			})
			ok, failure, err := Check(context.Background(), "127.0.0.1", port, Options{Host: "probe.example"})
			if err != nil {
				t.Fatalf("Check 失败: %v", err)
			}
			if tt.keep {
				if !ok {
					t.Fatalf("应保留，实际 failure=%+v", failure)
				}
				return
			}
			if ok || failure.Reason != reasonInvalidResponse {
				t.Fatalf("ok=%v failure=%+v, want invalid_response", ok, failure)
			}
			if !strings.Contains(failure.Detail, "响应体超过截断阈值") {
				t.Fatalf("Detail 缺少体积超限文案: %q", failure.Detail)
			}
		})
	}
}

// TestCheckHostTrim 验证前后空白被去除，且 trim 后的值用作请求 Host。
func TestCheckHostTrim(t *testing.T) {
	hosts := make(chan string, 1)
	port := newTLSPort(t, func(w http.ResponseWriter, r *http.Request) {
		hosts <- r.Host
		io.WriteString(w, `{"probe":"cfdata","ip":"1.2.3.4"}`)
	})
	ok, failure, err := Check(context.Background(), "127.0.0.1", port, Options{Host: "  probe.example  "})
	if err != nil || !ok {
		t.Fatalf("Check ok=%v failure=%+v err=%v", ok, failure, err)
	}
	if got := <-hosts; got != "probe.example" {
		t.Fatalf("请求 Host = %q, want %q", got, "probe.example")
	}
}

// selfSignedCertificate 生成测试用自签服务端证书。
func selfSignedCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成私钥失败: %v", err)
	}
	template := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "probe.example"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"probe.example"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("生成证书失败: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// newRawTLSPort 启动可精确控制响应字节的 TLS 服务器，返回其端口。
func newRawTLSPort(t *testing.T, respond func(net.Conn)) int {
	t.Helper()
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{selfSignedCertificate(t)}})
	if err != nil {
		t.Fatalf("监听 TLS 端口失败: %v", err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				respond(c)
			}(conn)
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port
}

// drainProbeRequest 读取并丢弃客户端请求头，确保随后的响应处于读取阶段。
func drainProbeRequest(conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	reader := bufio.NewReader(conn)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		if line == "\r\n" || line == "\n" {
			return
		}
	}
}

// TestCheckRawResponses 覆盖 ReadResponse 失败、零长度 body 与部分 body 分支。
func TestCheckRawResponses(t *testing.T) {
	validJSON := []byte(`{"probe":"cfdata","ip":"1.2.3.4"}`)
	tests := []struct {
		name    string
		respond func(net.Conn)
		keep    bool
		reason  string
	}{
		{
			name: "非 HTTP 响应",
			respond: func(c net.Conn) {
				drainProbeRequest(c)
				c.Write([]byte("not an http response\r\n"))
			},
			reason: reasonHTTPReadFailed,
		},
		{
			name: "声明长度但零 body",
			respond: func(c net.Conn) {
				drainProbeRequest(c)
				c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n"))
			},
			reason: reasonHTTPReadFailed,
		},
		{
			name: "部分 body 合法 JSON",
			respond: func(c net.Conn) {
				drainProbeRequest(c)
				c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n"))
				c.Write(validJSON)
			},
			keep: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			port := newRawTLSPort(t, tt.respond)
			ok, failure, err := Check(context.Background(), "127.0.0.1", port, Options{
				Host: "probe.example", Deadline: 2 * time.Second,
			})
			if err != nil {
				t.Fatalf("Check 失败: %v", err)
			}
			if tt.keep {
				if !ok {
					t.Fatalf("应保留，实际 failure=%+v", failure)
				}
				return
			}
			if ok || failure.Reason != tt.reason {
				t.Fatalf("ok=%v failure=%+v, want %q", ok, failure, tt.reason)
			}
		})
	}
}

// cancelingBody 在首次 Read 时取消 ctx，用于验证 ctx 取消优先。
type cancelingBody struct {
	data   []byte
	err    error
	cancel context.CancelFunc
	read   bool
}

// Read 首次读取时取消 ctx，并返回预设错误或数据。
func (b *cancelingBody) Read(p []byte) (int, error) {
	if !b.read {
		b.read = true
		b.cancel()
		if b.err != nil {
			return 0, b.err
		}
		return copy(p, b.data), io.EOF
	}
	return 0, io.EOF
}

// Close 无副作用。
func (b *cancelingBody) Close() error { return nil }

// TestEvaluateProbeResponseContextPriority 验证取消与合法 JSON / 零长度错误重合时
// 均返回 ctx.Err()。
func TestEvaluateProbeResponseContextPriority(t *testing.T) {
	validJSON := []byte(`{"probe":"cfdata","ip":"1.2.3.4"}`)
	tests := []struct {
		name    string
		data    []byte
		readErr error
	}{
		{name: "合法 JSON 与取消重合", data: validJSON},
		{name: "零长度+readErr 与取消重合", readErr: errors.New("boom")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			resp := &http.Response{
				StatusCode: http.StatusOK,
				Body:       &cancelingBody{data: tt.data, err: tt.readErr, cancel: cancel},
			}
			ok, failure, err := evaluateProbeResponse(ctx, resp, "127.0.0.1", 443)
			if ok || failure != (Failure{}) {
				t.Fatalf("ok=%v failure=%+v, want false 与零值", ok, failure)
			}
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("错误 = %v, want context.Canceled", err)
			}
		})
	}
}

// TestCountRateLimitedFailures 验证辅助函数只统计 rate_limited 分类，忽略其他原因，
// 且空输入返回 0、不修改入参切片。
func TestCountRateLimitedFailures(t *testing.T) {
	if got := CountRateLimitedFailures(nil); got != 0 {
		t.Fatalf("空切片计数 = %d，期望 0", got)
	}
	if got := CountRateLimitedFailures([]Failure{}); got != 0 {
		t.Fatalf("空非 nil 切片计数 = %d，期望 0", got)
	}
	failures := []Failure{
		{IP: "1.1.1.1", Port: 443, Reason: reasonRateLimited},
		{IP: "2.2.2.2", Port: 443, Reason: reasonHTTPBadStatus},
		{IP: "3.3.3.3", Port: 443, Reason: reasonRateLimited},
		{IP: "4.4.4.4", Port: 443, Reason: reasonRateLimited},
	}
	if got := CountRateLimitedFailures(failures); got != 3 {
		t.Fatalf("rate_limited 计数 = %d，期望 3", got)
	}
	if len(failures) != 4 || failures[0].Reason != reasonRateLimited {
		t.Fatalf("入参切片不应被修改: %+v", failures)
	}
}
