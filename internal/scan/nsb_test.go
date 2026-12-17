package scan

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/model"
	"github.com/PoemMisty/CFData-WEB/internal/netx"
)

// fakeASN 是可控 ASNLookup。
type fakeASN struct {
	number string
	org    string
	ok     bool
}

// Lookup 返回预设值。
func (f fakeASN) Lookup(string) (string, string, bool) { return f.number, f.org, f.ok }

// nsbTrace 构造带完整字段的 NSB trace 结果。
func nsbTrace(dial, ttfb time.Duration, colo, outbound string) *netx.TraceResult {
	return &netx.TraceResult{
		DialLatency: dial,
		Latency:     ttfb,
		StatusCode:  200,
		Trace: map[string]string{
			"colo": colo, "loc": "HK", "ip": outbound, "visit_scheme": "https",
			"tls": "TLSv1.3", "sni": "speed.cloudflare.com", "http": "HTTP/2",
			"warp": "off", "gateway": "off", "rbi": "off", "kex": "X25519",
			"ts": "2024-01-01T00:00:00Z",
		},
	}
}

// TestRunNSBTCPing 验证 tcping 3 次平均、字段映射、位置与 ASN 回填。
func TestRunNSBTCPing(t *testing.T) {
	port, cleanup := startTCPServer(t)
	defer cleanup()

	prober := &fakeProber{fn: func(context.Context, netx.TraceOptions) (*netx.TraceResult, error) {
		return nsbTrace(5*time.Millisecond, 7*time.Millisecond, "HKG", "203.0.113.9"), nil
	}}
	res, err := RunNSB(context.Background(), NSBOptions{
		Endpoints:   []Endpoint{{Host: "127.0.0.1", Port: port, OriginalInput: "example.com"}},
		Threads:     1,
		ResultLimit: 5,
		Locations:   testLocations(),
		ASN:         fakeASN{number: "AS13335", org: "Cloudflare", ok: true},
		Dialer:      &netx.Dialer{},
		Prober:      prober,
	})
	if err != nil {
		t.Fatalf("RunNSB 失败: %v", err)
	}
	if len(res) != 1 {
		t.Fatalf("结果数 = %d, want 1", len(res))
	}
	got := res[0]
	if got.IP != "127.0.0.1" || got.Port != port || got.OriginalInput != "example.com" {
		t.Fatalf("端点字段错误: %+v", got)
	}
	if got.LossRate != 0 {
		t.Fatalf("LossRate = %v, want 0", got.LossRate)
	}
	if got.TCPDuration <= 0 {
		t.Fatalf("TCPDuration = %v, want > 0", got.TCPDuration)
	}
	if got.Latency != fmt.Sprintf("%dms", got.TCPDuration.Milliseconds()) {
		t.Fatalf("Latency = %q, TCPDuration=%v", got.Latency, got.TCPDuration)
	}
	if got.DataCenter != "HKG" || got.LocCode != "HK" || got.Region != "Asia" || got.City != "Hong Kong" {
		t.Fatalf("DC/位置字段错误: %+v", got)
	}
	if got.OutboundIP != "203.0.113.9" || got.IPType != "IPv4" {
		t.Fatalf("出站/IP 类型错误: %+v", got)
	}
	if got.ASNNumber != "AS13335" || got.ASNOrg != "Cloudflare" {
		t.Fatalf("ASN 错误: %+v", got)
	}
	if got.VisitScheme != "https" || got.TLSVersion != "TLSv1.3" || got.SNI != "speed.cloudflare.com" ||
		got.HTTPVersion != "HTTP/2" || got.Warp != "off" || got.Gateway != "off" ||
		got.RBI != "off" || got.Kex != "X25519" || got.Timestamp != "2024-01-01T00:00:00Z" {
		t.Fatalf("trace 字段映射错误: %+v", got)
	}
	if prober.calls != 1 {
		t.Fatalf("trace 调用次数 = %d, want 1", prober.calls)
	}
}

// TestRunNSBTCPDelayRejectsAll 验证 tcping 延迟阈值拒绝所有握手。
func TestRunNSBTCPDelayRejectsAll(t *testing.T) {
	port, cleanup := startTCPServer(t)
	defer cleanup()

	var reasons []string
	_, err := RunNSB(context.Background(), NSBOptions{
		Endpoints:   []Endpoint{{Host: "127.0.0.1", Port: port, OriginalInput: "x"}},
		Threads:     1,
		ResultLimit: 5,
		Delay:       time.Nanosecond,
		Dialer:      &netx.Dialer{},
		Prober: &fakeProber{fn: func(context.Context, netx.TraceOptions) (*netx.TraceResult, error) {
			return nsbTrace(0, 0, "HKG", "1.1.1.1"), nil
		}},
		OnFailure: func(_ Endpoint, reason, _ string) { reasons = append(reasons, reason) },
	})
	if err != nil {
		t.Fatalf("RunNSB 失败: %v", err)
	}
	if len(reasons) != 1 || reasons[0] != failureTCPConnectFailed {
		t.Fatalf("失败 = %v, want [%s]", reasons, failureTCPConnectFailed)
	}
}

// TestRunNSBHTTPingDoublePrecheck 验证 httping 连接/TTFB 双预检与 TLS 折算。
func TestRunNSBHTTPingDoublePrecheck(t *testing.T) {
	tests := []struct {
		name       string
		tls        bool
		dial       time.Duration
		ttfb       time.Duration
		wantOK     bool
		wantDetail string
	}{
		{name: "非 TLS 连接超阈值", dial: 200 * time.Millisecond, ttfb: 10 * time.Millisecond, wantDetail: "connect"},
		{name: "非 TLS TTFB 超阈值", dial: 10 * time.Millisecond, ttfb: 140 * time.Millisecond, wantDetail: "ttfb"},
		{name: "非 TLS 双项通过", dial: 10 * time.Millisecond, ttfb: 120 * time.Millisecond, wantOK: true},
		{name: "TLS 连接超阈值", tls: true, dial: 500 * time.Millisecond, ttfb: 10 * time.Millisecond, wantDetail: "connect"},
		{name: "TLS TTFB 超阈值", tls: true, dial: 10 * time.Millisecond, ttfb: 420 * time.Millisecond, wantDetail: "ttfb"},
		{name: "TLS 双项通过", tls: true, dial: 10 * time.Millisecond, ttfb: 380 * time.Millisecond, wantOK: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			prober := &fakeProber{fn: func(context.Context, netx.TraceOptions) (*netx.TraceResult, error) {
				return nsbTrace(tt.dial, tt.ttfb, "HKG", "203.0.113.1"), nil
			}}
			var (
				gotReason, gotDetail string
				ok                   = true
			)
			res, err := RunNSB(context.Background(), NSBOptions{
				Endpoints:   []Endpoint{{Host: "1.1.1.1", Port: 443, OriginalInput: "1.1.1.1"}},
				Threads:     1,
				TLS:         tt.tls,
				Delay:       100 * time.Millisecond,
				ScanMode:    model.ScanModeHTTPing,
				ResultLimit: 5,
				Dialer:      &netx.Dialer{},
				Prober:      prober,
				OnFailure: func(_ Endpoint, reason, detail string) {
					ok = false
					gotReason, gotDetail = reason, detail
				},
			})
			if err != nil {
				t.Fatalf("RunNSB 失败: %v", err)
			}
			if tt.wantOK {
				if !ok || len(res) != 1 || res[0].LossRate != 0 || res[0].TCPDuration != tt.ttfb {
					t.Fatalf("应通过，实际 res=%+v reason=%s detail=%s", res, gotReason, gotDetail)
				}
				return
			}
			if ok || len(res) != 0 {
				t.Fatalf("应被拒绝，实际 res=%+v", res)
			}
			if gotReason != failureDelayExceeded || !strings.Contains(gotDetail, tt.wantDetail) {
				t.Fatalf("失败 = %s/%q, want delay_exceeded/%s", gotReason, gotDetail, tt.wantDetail)
			}
		})
	}
}

// TestRunNSBTraceURLUsesTLS 验证 trace URL 由 TLS 开关决定而非端口。
func TestRunNSBTraceURLUsesTLS(t *testing.T) {
	for _, tls := range []bool{false, true} {
		var gotURL string
		prober := &fakeProber{fn: func(_ context.Context, opts netx.TraceOptions) (*netx.TraceResult, error) {
			gotURL = opts.URL
			return nsbTrace(0, time.Millisecond, "HKG", "1.1.1.1"), nil
		}}
		_, err := RunNSB(context.Background(), NSBOptions{
			Endpoints:   []Endpoint{{Host: "1.1.1.1", Port: 80, OriginalInput: "1.1.1.1"}},
			Threads:     1,
			TLS:         tls,
			ScanMode:    model.ScanModeHTTPing,
			ResultLimit: 5,
			Dialer:      &netx.Dialer{},
			Prober:      prober,
		})
		if err != nil {
			t.Fatalf("RunNSB 失败: %v", err)
		}
		scheme := "http://"
		if tls {
			scheme = "https://"
		}
		if gotURL != scheme+netx.TraceURL {
			t.Fatalf("URL = %q, want %q", gotURL, scheme+netx.TraceURL)
		}
	}
}

// TestRunNSBTraceFailures 覆盖 colo 缺失、目标 DC 不匹配与 trace 非 2xx。
func TestRunNSBTraceFailures(t *testing.T) {
	tests := []struct {
		name   string
		target string
		tr     *netx.TraceResult
		err    error
		reason string
	}{
		{name: "缺少 colo", tr: nsbTrace(0, time.Millisecond, "", "1.1.1.1"), reason: failureTraceMissingColo},
		{name: "目标 DC 不匹配", target: "HKG", tr: nsbTrace(0, time.Millisecond, "SJC", "1.1.1.1"), reason: failureTargetDCMismatch},
		{name: "非 2xx", tr: &netx.TraceResult{StatusCode: 500}, err: errors.New("非 2xx"), reason: failureTraceBadStatus},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			prober := &fakeProber{fn: func(context.Context, netx.TraceOptions) (*netx.TraceResult, error) {
				return tt.tr, tt.err
			}}
			var got string
			res, err := RunNSB(context.Background(), NSBOptions{
				Endpoints:   []Endpoint{{Host: "1.1.1.1", Port: 443, OriginalInput: "1.1.1.1"}},
				Threads:     1,
				ScanMode:    model.ScanModeHTTPing,
				TargetDC:    tt.target,
				ResultLimit: 5,
				Dialer:      &netx.Dialer{},
				Prober:      prober,
				OnFailure:   func(_ Endpoint, reason, _ string) { got = reason },
			})
			if err != nil {
				t.Fatalf("RunNSB 失败: %v", err)
			}
			if len(res) != 0 || got != tt.reason {
				t.Fatalf("res=%+v reason=%q, want 空与 %q", res, got, tt.reason)
			}
		})
	}
}

// TestRunNSBResultLimitStrict 验证 accepted 严格不超过 ResultLimit。
func TestRunNSBResultLimitStrict(t *testing.T) {
	port, cleanup := startTCPServer(t)
	defer cleanup()

	eps := make([]Endpoint, 0, 4)
	for i := 0; i < 4; i++ {
		eps = append(eps, Endpoint{Host: "127.0.0.1", Port: port, OriginalInput: fmt.Sprintf("e%d", i)})
	}
	res, err := RunNSB(context.Background(), NSBOptions{
		Endpoints:   eps,
		Threads:     4,
		ResultLimit: 1,
		Dialer:      &netx.Dialer{},
		Prober: &fakeProber{fn: func(context.Context, netx.TraceOptions) (*netx.TraceResult, error) {
			return nsbTrace(0, time.Millisecond, "HKG", "1.1.1.1"), nil
		}},
	})
	if err != nil {
		t.Fatalf("RunNSB 失败: %v", err)
	}
	if len(res) != 1 {
		t.Fatalf("结果数 = %d, want 1（严格 limit）", len(res))
	}
}

// TestRunNSBCancelKeepsResults 验证取消返回已收集结果与 ctx.Err()。
func TestRunNSBCancelKeepsResults(t *testing.T) {
	port, cleanup := startTCPServer(t)
	defer cleanup()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var once sync.Once
	res, err := RunNSB(ctx, NSBOptions{
		Endpoints: []Endpoint{
			{Host: "127.0.0.1", Port: port, OriginalInput: "a"},
			{Host: "127.0.0.1", Port: port, OriginalInput: "b"},
		},
		Threads:     1,
		ResultLimit: 10,
		Dialer:      &netx.Dialer{},
		Prober: &fakeProber{fn: func(context.Context, netx.TraceOptions) (*netx.TraceResult, error) {
			return nsbTrace(0, time.Millisecond, "HKG", "1.1.1.1"), nil
		}},
		OnResult: func(model.IPTestResult) { once.Do(cancel) },
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("错误 = %v, want context.Canceled", err)
	}
	if len(res) != 1 {
		t.Fatalf("取消后结果数 = %d, want 1", len(res))
	}
}

// TestRunNSBEmptyAndValidation 覆盖空端点与参数校验。
func TestRunNSBEmptyAndValidation(t *testing.T) {
	res, err := RunNSB(context.Background(), NSBOptions{ResultLimit: 5, Dialer: &netx.Dialer{}})
	if err != nil || len(res) != 0 {
		t.Fatalf("空端点应返回空:nil，实际 res=%v err=%v", res, err)
	}
	base := NSBOptions{ResultLimit: 5, Dialer: &netx.Dialer{}}
	bad := []struct {
		name string
		mod  func(o *NSBOptions)
	}{
		{name: "ResultLimit", mod: func(o *NSBOptions) { o.ResultLimit = 0 }},
		{name: "Dialer", mod: func(o *NSBOptions) { o.Dialer = nil }},
		{name: "端口", mod: func(o *NSBOptions) { o.Endpoints = []Endpoint{{Host: "1.1.1.1", Port: 0}} }},
		{name: "空 Host", mod: func(o *NSBOptions) { o.Endpoints = []Endpoint{{Host: " ", Port: 80}} }},
	}
	for _, tt := range bad {
		t.Run(tt.name, func(t *testing.T) {
			opts := base
			tt.mod(&opts)
			if _, err := RunNSB(context.Background(), opts); err == nil {
				t.Fatal("非法参数应返回错误")
			}
		})
	}
}

// TestSortNSBResults 验证非测速与测速两种排序分支。
func TestSortNSBResults(t *testing.T) {
	base := func(ip string, loss float64, dur time.Duration) model.IPTestResult {
		return model.IPTestResult{IP: ip, LossRate: loss, TCPDuration: dur}
	}
	results := []model.IPTestResult{
		base("C", 0.2, 10*time.Millisecond),
		base("A", 0, 20*time.Millisecond),
		base("B", 0, 10*time.Millisecond),
	}
	SortNSBResults(results, false)
	want := []string{"B", "A", "C"}
	for i := range want {
		if results[i].IP != want[i] {
			t.Fatalf("非测速排序 = %v, want %v", ips(results), want)
		}
	}

	speed := []model.IPTestResult{
		{IP: "qualSlow", SpeedQualified: true, SpeedTested: true, DownloadSpeed: 50, TCPDuration: 5 * time.Millisecond},
		{IP: "qualFast", SpeedQualified: true, SpeedTested: true, DownloadSpeed: 100, TCPDuration: 20 * time.Millisecond},
		{IP: "unqual", SpeedTested: true, DownloadSpeed: 999, TCPDuration: time.Millisecond},
		{IP: "qualUntested", SpeedQualified: true, TCPDuration: 2 * time.Millisecond},
	}
	SortNSBResults(speed, true)
	want = []string{"qualFast", "qualSlow", "qualUntested", "unqual"}
	for i := range want {
		if speed[i].IP != want[i] {
			t.Fatalf("测速排序 = %v, want %v", ips(speed), want)
		}
	}
}

// ips 提取结果 IP 列表用于断言。
func ips(results []model.IPTestResult) []string {
	out := make([]string, len(results))
	for i, r := range results {
		out[i] = r.IP
	}
	return out
}

// TestNSBCSV 验证 compact/full 表头与行字段、ASN 占位与速度逻辑。
func TestNSBCSV(t *testing.T) {
	if got := len(NSBCSVHeaders(true)); got != 16 {
		t.Fatalf("compact 表头列数 = %d, want 16", got)
	}
	full := NSBCSVHeaders(false)
	if len(full) != 25 || full[0] != "IP地址" || full[len(full)-1] != "时间戳" {
		t.Fatalf("full 表头异常: %v", full)
	}

	r := model.IPTestResult{
		IP: "1.2.3.4", Port: 443, VisitScheme: "https", LossRate: 0.25,
		Latency: "12ms", SpeedText: "", SpeedTested: true, DownloadSpeed: 12.345,
		OutboundIP: "5.6.7.8", IPType: "IPv4", OriginalInput: "example.com",
		DataCenter: "HKG", LocCode: "HK", Region: "Asia", City: "City",
		ASNNumber: "", ASNOrg: "",
	}
	row := NSBCSVRow(r, true, true, model.ScanModeHTTPing)
	if len(row) != 16 {
		t.Fatalf("compact 行列数 = %d, want 16", len(row))
	}
	if row[2] != "true" || row[3] != "25%" || row[4] != "HTTPing" || row[6] != "12.35MB/s" {
		t.Fatalf("compact 行字段错误: %v", row)
	}
	if row[14] != "-" || row[15] != "-" {
		t.Fatalf("空 ASN 应为 -: %v", row)
	}
	fullRow := NSBCSVRow(r, false, false, model.ScanModeTCPing)
	if len(fullRow) != 25 || fullRow[4] != "TCPing" || fullRow[6] != "-" {
		t.Fatalf("full 行字段错误: %v", fullRow)
	}
	if fullRow[18] != r.SNI || fullRow[24] != r.Timestamp {
		t.Fatalf("full 行 trace 字段错误: %v", fullRow)
	}

	r.SpeedText = "9.99MB/s"
	if got := NSBCSVRow(r, true, true, model.ScanModeTCPing)[6]; got != "9.99MB/s" {
		t.Fatalf("SpeedText 优先失效: %q", got)
	}
	r.SpeedText, r.SpeedTested = "", false
	if got := NSBCSVRow(r, true, true, model.ScanModeTCPing)[6]; got != "未测速" {
		t.Fatalf("未测速文本 = %q", got)
	}
}
