package scan

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/geo"
	"github.com/PoemMisty/CFData-WEB/internal/model"
	"github.com/PoemMisty/CFData-WEB/internal/netx"
)

// fakeProber 是可控 TraceProber，记录调用次数。
type fakeProber struct {
	mu    sync.Mutex
	calls int
	fn    func(ctx context.Context, opts netx.TraceOptions) (*netx.TraceResult, error)
}

// FetchTrace 记录调用并委托注入函数。
func (f *fakeProber) FetchTrace(ctx context.Context, opts netx.TraceOptions) (*netx.TraceResult, error) {
	f.mu.Lock()
	f.calls++
	f.mu.Unlock()
	return f.fn(ctx, opts)
}

// testLocations 返回包含 HKG 的位置表。
func testLocations() *geo.Locations {
	return geo.NewLocations(map[string]model.Location{
		"HKG": {Iata: "HKG", Cca2: "HK", Region: "Asia", City: "Hong Kong"},
	})
}

// traceOK 构造成功 trace 结果。
func traceOK(dial, ttfb time.Duration, colo string) *netx.TraceResult {
	trace := map[string]string{}
	if colo != "" {
		trace["colo"] = colo
	}
	return &netx.TraceResult{
		Latency:     ttfb,
		DialLatency: dial,
		StatusCode:  200,
		Body:        "colo=" + colo + "\n",
		Trace:       trace,
	}
}

// TestRunOfficialTCPing 验证 tcping 用 DialLatency、延迟筛选、排序与 DC 聚合。
func TestRunOfficialTCPing(t *testing.T) {
	prober := &fakeProber{fn: func(_ context.Context, opts netx.TraceOptions) (*netx.TraceResult, error) {
		switch opts.IP {
		case "1.1.1.1":
			return traceOK(10*time.Millisecond, 99*time.Millisecond, "HKG"), nil
		case "2.2.2.2":
			return traceOK(20*time.Millisecond, 99*time.Millisecond, "SJC"), nil
		default:
			return traceOK(30*time.Millisecond, 99*time.Millisecond, "HKG"), nil
		}
	}}

	var (
		gotResults  []model.ScanResult
		gotFailures []string
		progDone    int
		progTotal   int
	)
	res, dc, err := RunOfficial(context.Background(), OfficialOptions{
		IPType:    4,
		Threads:   3,
		Port:      443,
		Delay:     25 * time.Millisecond,
		Source:    BytesSource([]byte("1.1.1.1/32\n2.2.2.2/32\n3.3.3.3/32\n")),
		Locations: testLocations(),
		Dialer:    &netx.Dialer{},
		Prober:    prober,
		OnProgress: func(done, total int) {
			progDone, progTotal = done, total
		},
		OnResult: func(r model.ScanResult) {
			gotResults = append(gotResults, r)
		},
		OnFailure: func(ip, reason, _ string) {
			gotFailures = append(gotFailures, ip+":"+reason)
		},
	})
	if err != nil {
		t.Fatalf("RunOfficial 失败: %v", err)
	}
	if len(res) != 2 {
		t.Fatalf("结果数 = %d, want 2（3.3.3.3 超延迟）", len(res))
	}
	if res[0].IP != "1.1.1.1" || res[1].IP != "2.2.2.2" {
		t.Fatalf("排序错误: %s, %s", res[0].IP, res[1].IP)
	}
	if res[0].TCPDuration != 10*time.Millisecond {
		t.Fatalf("tcping 应使用 DialLatency，实际 %v", res[0].TCPDuration)
	}
	if res[0].LatencyStr != "10ms" {
		t.Fatalf("LatencyStr = %q, want 10ms", res[0].LatencyStr)
	}
	if res[0].DCCountry != "HK" || res[0].Region != "Asia" || res[0].City != "Hong Kong" {
		t.Fatalf("HKG 位置回填错误: %+v", res[0])
	}
	if res[1].DCCountry != "" || res[1].City != "" {
		t.Fatalf("未命中 DC 应留空: %+v", res[1])
	}
	if len(gotFailures) != 1 || gotFailures[0] != "3.3.3.3:delay_exceeded" {
		t.Fatalf("失败 = %v, want [3.3.3.3:delay_exceeded]", gotFailures)
	}
	if progDone != 3 || progTotal != 3 {
		t.Fatalf("进度 = %d/%d, want 3/3", progDone, progTotal)
	}
	if len(gotResults) != 2 {
		t.Fatalf("OnResult 次数 = %d, want 2", len(gotResults))
	}
	if len(dc) != 2 || dc[0].DataCenter != "HKG" || dc[0].IPCount != 1 || dc[0].MinLatency != 10 {
		t.Fatalf("DC 聚合错误: %+v", dc)
	}
	if dc[1].DataCenter != "SJC" || dc[1].MinLatency != 20 {
		t.Fatalf("DC[1] 错误: %+v", dc[1])
	}
}

// TestRunOfficialHTTPingDelayPrecheck 验证 httping 的“连接耗时 + TTFB”双预检
// 与按端口折算的 effectiveDelay。
func TestRunOfficialHTTPingDelayPrecheck(t *testing.T) {
	const delay = 100 * time.Millisecond
	tests := []struct {
		name       string
		port       int
		dial       time.Duration
		ttfb       time.Duration
		wantOK     bool
		wantDetail string
	}{
		{name: "非 TLS 连接超阈值", port: 80, dial: 200 * time.Millisecond, ttfb: 10 * time.Millisecond, wantDetail: "connect"},
		{name: "非 TLS TTFB 超阈值", port: 80, dial: 10 * time.Millisecond, ttfb: 140 * time.Millisecond, wantDetail: "ttfb"},
		{name: "非 TLS 双项通过", port: 80, dial: 10 * time.Millisecond, ttfb: 120 * time.Millisecond, wantOK: true},
		{name: "TLS 连接超阈值", port: 443, dial: 500 * time.Millisecond, ttfb: 10 * time.Millisecond, wantDetail: "connect"},
		{name: "TLS TTFB 超阈值", port: 443, dial: 10 * time.Millisecond, ttfb: 420 * time.Millisecond, wantDetail: "ttfb"},
		{name: "TLS 双项通过", port: 443, dial: 10 * time.Millisecond, ttfb: 380 * time.Millisecond, wantOK: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			prober := &fakeProber{fn: func(context.Context, netx.TraceOptions) (*netx.TraceResult, error) {
				return traceOK(tt.dial, tt.ttfb, "HKG"), nil
			}}
			var gotReason, gotDetail string
			res, _, err := RunOfficial(context.Background(), OfficialOptions{
				IPType: 4, Threads: 1, Port: tt.port, Delay: delay,
				ScanMode: model.ScanModeHTTPing,
				Source:   BytesSource([]byte("1.1.1.1/32\n")),
				Dialer:   &netx.Dialer{},
				Prober:   prober,
				OnFailure: func(_, reason, detail string) {
					gotReason, gotDetail = reason, detail
				},
			})
			if err != nil {
				t.Fatalf("RunOfficial 失败: %v", err)
			}
			if tt.wantOK {
				if len(res) != 1 || res[0].IP != "1.1.1.1" {
					t.Fatalf("结果 = %+v, want 仅 1.1.1.1", res)
				}
				if res[0].TCPDuration != tt.ttfb {
					t.Fatalf("httping 应使用 Latency，实际 %v", res[0].TCPDuration)
				}
				if gotReason != "" {
					t.Fatalf("不应上报失败，实际 reason=%s detail=%s", gotReason, gotDetail)
				}
				return
			}
			if len(res) != 0 {
				t.Fatalf("应被双预检拒绝，实际结果 %+v", res)
			}
			if gotReason != failureDelayExceeded || !strings.Contains(gotDetail, tt.wantDetail) {
				t.Fatalf("失败 = %s/%q, want delay_exceeded/%s", gotReason, gotDetail, tt.wantDetail)
			}
		})
	}
}

// TestRunOfficialDelayDisabled 验证 Delay=0 时不筛选。
func TestRunOfficialDelayDisabled(t *testing.T) {
	prober := &fakeProber{fn: func(context.Context, netx.TraceOptions) (*netx.TraceResult, error) {
		return traceOK(time.Second, 10*time.Second, "HKG"), nil
	}}
	res, _, err := RunOfficial(context.Background(), OfficialOptions{
		IPType: 4, Port: 443,
		Source: BytesSource([]byte("1.1.1.1/32\n")),
		Dialer: &netx.Dialer{}, Prober: prober,
	})
	if err != nil {
		t.Fatalf("RunOfficial 失败: %v", err)
	}
	if len(res) != 1 {
		t.Fatalf("Delay=0 不应筛选，实际结果 %d", len(res))
	}
}

// TestRunOfficialFailureClassification 覆盖各失败分类。
func TestRunOfficialFailureClassification(t *testing.T) {
	connectErr := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	tests := []struct {
		name   string
		tr     *netx.TraceResult
		err    error
		reason string
	}{
		{name: "非 2xx", tr: &netx.TraceResult{StatusCode: 500}, err: errors.New("非 2xx"), reason: failureTraceBadStatus},
		{name: "读取失败", err: errors.New("netx: 读取响应失败: boom"), reason: failureTraceReadFailed},
		{name: "连接失败", err: connectErr, reason: failureTCPConnectFailed},
		{name: "其他请求失败", err: errors.New("some error"), reason: failureTraceRequestFailed},
		{name: "缺少 colo", tr: &netx.TraceResult{StatusCode: 200, Trace: map[string]string{}}, reason: failureTraceMissingColo},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			prober := &fakeProber{fn: func(context.Context, netx.TraceOptions) (*netx.TraceResult, error) {
				return tt.tr, tt.err
			}}
			var got []string
			res, _, err := RunOfficial(context.Background(), OfficialOptions{
				IPType: 4, Threads: 1, Port: 443,
				Source: BytesSource([]byte("1.1.1.1/32\n")),
				Dialer: &netx.Dialer{}, Prober: prober,
				OnFailure: func(_, reason, _ string) { got = append(got, reason) },
			})
			if err != nil {
				t.Fatalf("RunOfficial 失败: %v", err)
			}
			if len(res) != 0 {
				t.Fatalf("失败不应产出结果，实际 %+v", res)
			}
			if len(got) != 1 || got[0] != tt.reason {
				t.Fatalf("失败原因 = %v, want [%s]", got, tt.reason)
			}
		})
	}
}

// TestRunOfficialCancelKeepsResults 验证取消返回已收集结果与 ctx.Err()。
func TestRunOfficialCancelKeepsResults(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	first := make(chan struct{})
	var once sync.Once
	prober := &fakeProber{fn: func(ctx context.Context, opts netx.TraceOptions) (*netx.TraceResult, error) {
		if opts.IP == "1.1.1.1" {
			once.Do(func() { close(first) })
			return traceOK(10*time.Millisecond, 10*time.Millisecond, "HKG"), nil
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}}

	done := make(chan struct {
		res []model.ScanResult
		err error
	}, 1)
	go func() {
		res, _, err := RunOfficial(ctx, OfficialOptions{
			IPType: 4, Threads: 1, Port: 443,
			Source: BytesSource([]byte("1.1.1.1/32\n2.2.2.2/32\n3.3.3.3/32\n")),
			Dialer: &netx.Dialer{}, Prober: prober,
		})
		done <- struct {
			res []model.ScanResult
			err error
		}{res, err}
	}()

	<-first
	cancel()
	out := <-done
	if !errors.Is(out.err, context.Canceled) {
		t.Fatalf("错误 = %v, want context.Canceled", out.err)
	}
	if len(out.res) != 1 || out.res[0].IP != "1.1.1.1" {
		t.Fatalf("取消后结果 = %+v, want 保留 1.1.1.1", out.res)
	}
}

// TestRunOfficialEmptyAndValidation 覆盖空输入与参数校验。
func TestRunOfficialEmptyAndValidation(t *testing.T) {
	res, dc, err := RunOfficial(context.Background(), OfficialOptions{
		IPType: 4, Port: 443,
		Source: BytesSource([]byte("\n  \n")),
		Dialer: &netx.Dialer{},
	})
	if err != nil {
		t.Fatalf("空输入不应报错: %v", err)
	}
	if len(res) != 0 || len(dc) != 0 {
		t.Fatalf("空输入结果应为空: res=%v dc=%v", res, dc)
	}

	base := OfficialOptions{IPType: 4, Port: 443, Source: BytesSource(nil), Dialer: &netx.Dialer{}}
	bad := []struct {
		name string
		mod  func(o *OfficialOptions)
	}{
		{name: "IPType", mod: func(o *OfficialOptions) { o.IPType = 5 }},
		{name: "端口", mod: func(o *OfficialOptions) { o.Port = 0 }},
		{name: "Source", mod: func(o *OfficialOptions) { o.Source = nil }},
		{name: "Dialer", mod: func(o *OfficialOptions) { o.Dialer = nil }},
	}
	for _, tt := range bad {
		t.Run(tt.name, func(t *testing.T) {
			opts := base
			tt.mod(&opts)
			if _, _, err := RunOfficial(context.Background(), opts); err == nil {
				t.Fatal("非法参数应返回错误")
			}
		})
	}
}
