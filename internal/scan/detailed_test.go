package scan

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/model"
	"github.com/PoemMisty/CFData-WEB/internal/netx"
)

// startTCPServer 启动一个接受后立即关闭连接的 TCP 服务器，返回端口与清理函数。
func startTCPServer(t *testing.T) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听失败: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = ln.Close() }
}

// startTraceHTTPServer 启动一个返回固定 trace 的明文 HTTP 服务器。
func startTraceHTTPServer(t *testing.T, body string) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听失败: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				reader := bufio.NewReader(c)
				for {
					line, err := reader.ReadString('\n')
					if err != nil {
						return
					}
					if line == "\r\n" || line == "\n" {
						break
					}
				}
				_, _ = fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
			}(conn)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = ln.Close() }
}

// TestRunDetailedTCPingLocal 验证本地真实 TCP 服务下的 10 次统计与字段回填。
func TestRunDetailedTCPingLocal(t *testing.T) {
	port, cleanup := startTCPServer(t)
	defer cleanup()

	var mu sync.Mutex
	attempts := 0
	opts := DetailedOptions{
		Candidates: []model.ScanResult{{IP: "127.0.0.1", Port: port, DataCenter: "HKG", DCCountry: "HK", Region: "Asia", City: "Hong Kong"}},
		Threads:    1,
		Port:       port,
		Dialer:     &netx.Dialer{},
		tcpPing: func(ctx context.Context, p netx.ProbeOptions) (time.Duration, error) {
			mu.Lock()
			attempts++
			mu.Unlock()
			return netx.TCPing(ctx, p)
		},
	}
	res, err := RunDetailedTest(context.Background(), opts)
	if err != nil {
		t.Fatalf("RunDetailedTest 失败: %v", err)
	}
	if len(res) != 1 {
		t.Fatalf("结果数 = %d, want 1", len(res))
	}
	got := res[0]
	if got.LossRate != 0 {
		t.Fatalf("LossRate = %v, want 0", got.LossRate)
	}
	if got.MinLatency <= 0 || got.MaxLatency < got.MinLatency || got.AvgLatency < got.MinLatency || got.AvgLatency > got.MaxLatency {
		t.Fatalf("延迟统计异常: %+v", got)
	}
	if got.DataCenter != "HKG" || got.DCCountry != "HK" || got.Region != "Asia" || got.City != "Hong Kong" {
		t.Fatalf("DC 回填错误: %+v", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if attempts != detailedTCPAttempts {
		t.Fatalf("尝试次数 = %d, want %d", attempts, detailedTCPAttempts)
	}
}

// TestRunDetailedTCPingPartial 用注入 ping 验证部分失败与丢包率。
func TestRunDetailedTCPingPartial(t *testing.T) {
	calls := 0
	opts := DetailedOptions{
		Candidates: []model.ScanResult{{IP: "1.1.1.1", Port: 443, DataCenter: "HKG"}},
		Threads:    1,
		Port:       443,
		Dialer:     &netx.Dialer{},
		tcpPing: func(context.Context, netx.ProbeOptions) (time.Duration, error) {
			calls++
			if calls <= 7 {
				return 15 * time.Millisecond, nil
			}
			return 0, errors.New("boom")
		},
	}
	res, err := RunDetailedTest(context.Background(), opts)
	if err != nil {
		t.Fatalf("RunDetailedTest 失败: %v", err)
	}
	if len(res) != 1 {
		t.Fatalf("结果数 = %d, want 1", len(res))
	}
	if want := 0.3; res[0].LossRate != want {
		t.Fatalf("LossRate = %v, want %v", res[0].LossRate, want)
	}
	if res[0].MinLatency != 15*time.Millisecond || res[0].MaxLatency != 15*time.Millisecond {
		t.Fatalf("延迟统计 = %+v, want 15ms", res[0])
	}
}

// TestRunDetailedTCPingAllFail 验证全部失败时无结果并上报失败。
func TestRunDetailedTCPingAllFail(t *testing.T) {
	var failures []string
	opts := DetailedOptions{
		Candidates: []model.ScanResult{{IP: "1.1.1.1", Port: 443}},
		Threads:    1,
		Port:       443,
		Dialer:     &netx.Dialer{},
		tcpPing: func(context.Context, netx.ProbeOptions) (time.Duration, error) {
			return 0, errors.New("boom")
		},
		OnFailure: func(ip, reason, _ string) { failures = append(failures, ip+":"+reason) },
	}
	res, err := RunDetailedTest(context.Background(), opts)
	if err != nil {
		t.Fatalf("RunDetailedTest 失败: %v", err)
	}
	if len(res) != 0 {
		t.Fatalf("全失败不应产出结果: %+v", res)
	}
	if len(failures) != 1 || failures[0] != "1.1.1.1:"+failureLatencyTestFailed {
		t.Fatalf("失败 = %v", failures)
	}
}

// TestRunDetailedHTTPingLocal 验证本地明文 trace 服务器的 3 次统计与 DC 回填。
func TestRunDetailedHTTPingLocal(t *testing.T) {
	port, cleanup := startTraceHTTPServer(t, "colo=HKG\n")
	defer cleanup()

	res, err := RunDetailedTest(context.Background(), DetailedOptions{
		Candidates: []model.ScanResult{{IP: "127.0.0.1", Port: port, DataCenter: "HKG", DCCountry: "HK", City: "Hong Kong"}},
		Threads:    1,
		Port:       port,
		ScanMode:   model.ScanModeHTTPing,
		Dialer:     &netx.Dialer{},
	})
	if err != nil {
		t.Fatalf("RunDetailedTest 失败: %v", err)
	}
	if len(res) != 1 {
		t.Fatalf("结果数 = %d, want 1", len(res))
	}
	got := res[0]
	if got.LossRate != 0 {
		t.Fatalf("LossRate = %v, want 0", got.LossRate)
	}
	if got.MinLatency <= 0 {
		t.Fatalf("MinLatency = %v, want > 0", got.MinLatency)
	}
	if got.DataCenter != "HKG" || got.DCCountry != "HK" || got.City != "Hong Kong" {
		t.Fatalf("DC 回填错误: %+v", got)
	}
}

// TestRunDetailedHTTPingPartial 用假 Prober 验证 3 次尝试中的部分失败。
func TestRunDetailedHTTPingPartial(t *testing.T) {
	calls := 0
	prober := &fakeProber{fn: func(context.Context, netx.TraceOptions) (*netx.TraceResult, error) {
		calls++
		if calls < detailedHTTPAttempts {
			return traceOK(time.Millisecond, 10*time.Millisecond, "HKG"), nil
		}
		return nil, errors.New("trace failed")
	}}
	res, err := RunDetailedTest(context.Background(), DetailedOptions{
		Candidates: []model.ScanResult{{IP: "1.1.1.1", Port: 443, DataCenter: "HKG"}},
		Threads:    1,
		Port:       443,
		ScanMode:   model.ScanModeHTTPing,
		Dialer:     &netx.Dialer{},
		Prober:     prober,
	})
	if err != nil {
		t.Fatalf("RunDetailedTest 失败: %v", err)
	}
	if len(res) != 1 {
		t.Fatalf("结果数 = %d, want 1", len(res))
	}
	if want := 1.0 / detailedHTTPAttempts; res[0].LossRate != want {
		t.Fatalf("LossRate = %v, want %v", res[0].LossRate, want)
	}
}

// TestRunDetailedSortFilterFold 验证 DC 过滤、IP 折叠与排序规则。
func TestRunDetailedSortFilterFold(t *testing.T) {
	perIP := make(map[string]int)
	opts := DetailedOptions{
		Candidates: []model.ScanResult{
			{IP: "1.1.1.1", Port: 443, DataCenter: "HKG", City: "first"},
			{IP: "1.1.1.1", Port: 443, DataCenter: "HKG", City: "second"},
			{IP: "2.2.2.2", Port: 443, DataCenter: "HKG"},
			{IP: "3.3.3.3", Port: 443, DataCenter: "SJC"},
			{IP: "4.4.4.4", Port: 443, DataCenter: "HKG"},
		},
		DC:      "HKG",
		Threads: 1,
		Port:    443,
		Dialer:  &netx.Dialer{},
		tcpPing: func(_ context.Context, p netx.ProbeOptions) (time.Duration, error) {
			perIP[p.IP]++
			switch p.IP {
			case "1.1.1.1":
				return 10 * time.Millisecond, nil
			case "2.2.2.2":
				return 20 * time.Millisecond, nil
			default:
				// 4.4.4.4 首次失败，其余成功：丢包率 0.1，排序时排在最后。
				if perIP[p.IP] == 1 {
					return 0, errors.New("once")
				}
				return 5 * time.Millisecond, nil
			}
		},
	}
	res, err := RunDetailedTest(context.Background(), opts)
	if err != nil {
		t.Fatalf("RunDetailedTest 失败: %v", err)
	}
	if len(res) != 3 {
		t.Fatalf("结果数 = %d, want 3（过滤 SJC + 折叠重复）", len(res))
	}
	order := []string{res[0].IP, res[1].IP, res[2].IP}
	want := []string{"1.1.1.1", "2.2.2.2", "4.4.4.4"}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("排序 = %v, want %v", order, want)
		}
	}
	if res[0].City != "first" {
		t.Fatalf("折叠应保留首个，City = %q", res[0].City)
	}
	if res[2].LossRate != 0.1 {
		t.Fatalf("LossRate = %v, want 0.1", res[2].LossRate)
	}
}

// TestRunDetailedDCFilterTrimAndFold 验证 DC 过滤为 trim + 大小写不敏感（与
// RunNSB 的 TargetDC 一致），且多候选中只保留匹配 DC 的 IP、折叠去重逻辑不变。
func TestRunDetailedDCFilterTrimAndFold(t *testing.T) {
	perIP := make(map[string]int)
	opts := DetailedOptions{
		Candidates: []model.ScanResult{
			{IP: "1.1.1.1", Port: 443, DataCenter: "HKG", City: "first"},
			{IP: "1.1.1.1", Port: 443, DataCenter: "HKG", City: "second"},
			{IP: "2.2.2.2", Port: 443, DataCenter: " hkg "},
			{IP: "3.3.3.3", Port: 443, DataCenter: "SJC"},
			{IP: "4.4.4.4", Port: 443, DataCenter: "Hkg"},
		},
		DC:      " hkg ",
		Threads: 1,
		Port:    443,
		Dialer:  &netx.Dialer{},
		tcpPing: func(_ context.Context, p netx.ProbeOptions) (time.Duration, error) {
			perIP[p.IP]++
			return 10 * time.Millisecond, nil
		},
	}
	res, err := RunDetailedTest(context.Background(), opts)
	if err != nil {
		t.Fatalf("RunDetailedTest 失败: %v", err)
	}
	if len(res) != 3 {
		t.Fatalf("结果数 = %d, want 3（trim+大小写不敏感命中 HKG，排除 SJC，折叠重复）", len(res))
	}
	got := []string{res[0].IP, res[1].IP, res[2].IP}
	want := []string{"1.1.1.1", "2.2.2.2", "4.4.4.4"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("IP = %v, want %v", got, want)
		}
	}
	if _, ok := perIP["3.3.3.3"]; ok {
		t.Fatalf("SJC 候选不应被测试: %v", perIP)
	}
	if res[0].City != "first" {
		t.Fatalf("折叠应保留首个，City = %q", res[0].City)
	}
	for ip, n := range perIP {
		if n != detailedTCPAttempts {
			t.Fatalf("IP %s 尝试次数 = %d, want %d", ip, n, detailedTCPAttempts)
		}
	}
}

// TestRunDetailedCancelKeepsResults 验证取消返回已收集结果与 ctx.Err()。
func TestRunDetailedCancelKeepsResults(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	collected := make(chan struct{})
	var once sync.Once
	opts := DetailedOptions{
		Candidates: []model.ScanResult{
			{IP: "1.1.1.1", Port: 443, DataCenter: "HKG"},
			{IP: "2.2.2.2", Port: 443, DataCenter: "HKG"},
		},
		Threads: 1,
		Port:    443,
		Dialer:  &netx.Dialer{},
		tcpPing: func(ctx context.Context, p netx.ProbeOptions) (time.Duration, error) {
			if p.IP == "1.1.1.1" {
				return 10 * time.Millisecond, nil
			}
			<-ctx.Done()
			return 0, ctx.Err()
		},
		OnResult: func(model.TestResult) { once.Do(func() { close(collected) }) },
	}
	done := make(chan struct {
		res []model.TestResult
		err error
	}, 1)
	go func() {
		res, err := RunDetailedTest(ctx, opts)
		done <- struct {
			res []model.TestResult
			err error
		}{res, err}
	}()

	<-collected
	cancel()
	out := <-done
	if !errors.Is(out.err, context.Canceled) {
		t.Fatalf("错误 = %v, want context.Canceled", out.err)
	}
	if len(out.res) != 1 || out.res[0].IP != "1.1.1.1" {
		t.Fatalf("取消后结果 = %+v, want 保留 1.1.1.1", out.res)
	}
}

// TestRunDetailedEmptyAndValidation 覆盖空候选、DC 不匹配、参数校验与预取消。
func TestRunDetailedEmptyAndValidation(t *testing.T) {
	if res, err := RunDetailedTest(context.Background(), DetailedOptions{
		Port: 443, Dialer: &netx.Dialer{},
	}); err != nil || len(res) != 0 {
		t.Fatalf("空候选应返回空:nil，实际 res=%v err=%v", res, err)
	}

	if res, err := RunDetailedTest(context.Background(), DetailedOptions{
		Candidates: []model.ScanResult{{IP: "1.1.1.1", DataCenter: "HKG"}},
		DC:         "SJC", Port: 443, Dialer: &netx.Dialer{},
	}); err != nil || len(res) != 0 {
		t.Fatalf("DC 不匹配应返回空:nil，实际 res=%v err=%v", res, err)
	}

	if _, err := RunDetailedTest(context.Background(), DetailedOptions{
		Port: 0, Dialer: &netx.Dialer{},
	}); err == nil {
		t.Fatal("非法端口应报错")
	}
	if _, err := RunDetailedTest(context.Background(), DetailedOptions{
		Port: 443,
	}); err == nil {
		t.Fatal("缺少 Dialer 应报错")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := RunDetailedTest(ctx, DetailedOptions{
		Candidates: []model.ScanResult{{IP: "1.1.1.1", Port: 443}},
		Port:       443,
		Dialer:     &netx.Dialer{},
		tcpPing: func(context.Context, netx.ProbeOptions) (time.Duration, error) {
			return 0, io.EOF
		},
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("预取消错误 = %v, want context.Canceled", err)
	}
}
