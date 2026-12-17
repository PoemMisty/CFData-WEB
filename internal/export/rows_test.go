package export

import (
	"math"
	"testing"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/model"
)

// TestOfficialRowsScansOnly 验证仅有扫描结果时按延迟升序构建行（无 speed）。
func TestOfficialRowsScansOnly(t *testing.T) {
	scans := []model.ScanResult{
		{IP: "1.1.1.1", Port: 443, DataCenter: "SJC", DCCountry: "US", Region: "California", City: "San Jose", LatencyStr: "30ms"},
		{IP: "2.2.2.2", Port: 80, DataCenter: "HKG", DCCountry: "HK", Region: "HK", City: "Hong Kong", LatencyStr: "10ms"},
	}
	rows := OfficialRows(scans, nil, model.ScanModeTCPing)
	if len(rows) != 2 {
		t.Fatalf("行数 = %d, want 2", len(rows))
	}
	// 延迟低的在前。
	if rows[0]["ip"] != "2.2.2.2" || rows[1]["ip"] != "1.1.1.1" {
		t.Fatalf("排序错误: %q, %q", rows[0]["ip"], rows[1]["ip"])
	}
	if rows[0]["ipport"] != "2.2.2.2:80" {
		t.Fatalf("ipport = %q", rows[0]["ipport"])
	}
	if rows[0]["dc"] != "HKG" || rows[0]["dcCountry"] != "HK" || rows[0]["city"] != "Hong Kong" {
		t.Fatalf("字段映射错误: %+v", rows[0])
	}
	if rows[0]["latency"] != "10ms" {
		t.Fatalf("latency = %q, want 10ms", rows[0]["latency"])
	}
	if rows[0]["scanMode"] != "TCPing" {
		t.Fatalf("scanMode = %q", rows[0]["scanMode"])
	}
	if _, ok := rows[0]["speed"]; ok {
		t.Fatalf("仅扫描结果不应包含 speed: %+v", rows[0])
	}
}

// TestOfficialRowsTests 验证以测试结果为主时的 port/dc 回退、延迟格式与排序。
func TestOfficialRowsTests(t *testing.T) {
	scans := []model.ScanResult{
		{IP: "1.1.1.1", Port: 2053, DataCenter: "SJC", DCCountry: "US", Region: "scan-region", City: "scan-city"},
	}
	tests := []model.TestResult{
		{IP: "1.1.1.1", Port: 9999, AvgLatency: 15 * time.Millisecond, Speed: "12.34MB/s"},
		{IP: "2.2.2.2", Port: 443, DataCenter: "LAX", DCCountry: "US", Region: "Cali", City: "LA", AvgLatency: 5 * time.Millisecond},
		{IP: "3.3.3.3", Port: 80, DataCenter: "FRA", DCCountry: "DE", AvgLatency: 100 * time.Millisecond, Speed: "99.00MB/s"},
	}
	rows := OfficialRows(scans, tests, model.ScanModeHTTPing)
	if len(rows) != 3 {
		t.Fatalf("行数 = %d, want 3", len(rows))
	}
	// 有可用 speed 的在前且降序：3.3.3.3(99) → 1.1.1.1(12.34) → 2.2.2.2(无)。
	order := []string{"3.3.3.3", "1.1.1.1", "2.2.2.2"}
	for i, want := range order {
		if rows[i]["ip"] != want {
			t.Fatalf("排序[%d] = %q, want %q", i, rows[i]["ip"], want)
		}
	}

	// 1.1.1.1：port 取扫描结果的 2053；dc/dcCountry/region/city 均取扫描结果。
	r := rows[1]
	if r["port"] != "2053" || r["ipport"] != "1.1.1.1:2053" {
		t.Fatalf("port 回退错误: %+v", r)
	}
	if r["dc"] != "SJC" || r["dcCountry"] != "US" {
		t.Fatalf("dc 映射错误: %+v", r)
	}
	// region/city 与 dc 同源取 scan（scan-region/scan-city），而非 test 自带的空值。
	if r["region"] != "scan-region" || r["city"] != "scan-city" {
		t.Fatalf("region/city 未取扫描值: %+v", r)
	}
	if r["latency"] != "15ms" || r["speed"] != "12.34MB/s" {
		t.Fatalf("latency/speed = %q/%q", r["latency"], r["speed"])
	}
	if r["scanMode"] != "HTTPing" {
		t.Fatalf("scanMode = %q", r["scanMode"])
	}

	// 2.2.2.2：无扫描结果 → port 用测试的 443，dc/region/city 回退到测试自身。
	r2 := rows[2]
	if r2["port"] != "443" || r2["dc"] != "LAX" || r2["region"] != "Cali" || r2["city"] != "LA" {
		t.Fatalf("无扫描结果回退错误: %+v", r2)
	}
	if r2["speed"] != "" {
		t.Fatalf("speed = %q, want 空", r2["speed"])
	}
}

// TestNSBRows 验证 NSB 行字段映射、TLS/丢包/测速三态与 ASN 回退。
func TestNSBRows(t *testing.T) {
	results := []model.IPTestResult{
		{
			IP: "1.1.1.1", Port: 443, VisitScheme: "https", LossRate: 0.25,
			Latency: "30ms", SpeedTested: true, DownloadSpeed: 12.345,
			DataCenter: "SJC", LocCode: "LAX", Region: "CA", City: "SJ",
			OriginalInput: "1.1.1.1", IPType: "IPv4", ASNOrg: "Cloudflare",
		},
		{
			IP: "2606:4700::1", Port: 80, VisitScheme: "http", LossRate: 0,
			Latency: "8ms", SpeedTested: false,
			ASNNumber: "13335", IPType: "IPv6",
		},
		{
			IP: "3.3.3.3", Port: 443, VisitScheme: "https",
			SpeedTested: true, DownloadSpeed: 1, SpeedText: "88.88MB/s",
		},
	}
	rows := NSBRows(results, model.ScanModeHTTPing, true)
	if len(rows) != 3 {
		t.Fatalf("行数 = %d, want 3", len(rows))
	}

	r0 := rows[0]
	if r0["tls"] != "true" || r0["lossRate"] != "25%" {
		t.Fatalf("tls/lossRate = %q/%q", r0["tls"], r0["lossRate"])
	}
	// SpeedText 为空且已测速 → "%.2fMB/s"（DownloadSpeed 已是 MB/s）。
	if r0["speed"] != "12.35MB/s" {
		t.Fatalf("speed = %q, want 12.35MB/s", r0["speed"])
	}
	if r0["asnNumber"] != "-" || r0["asnOrg"] != "Cloudflare" {
		t.Fatalf("ASN 回退错误: %+v", r0)
	}
	if r0["dc"] != "SJC" || r0["loc"] != "LAX" || r0["region"] != "CA" || r0["city"] != "SJ" {
		t.Fatalf("字段映射错误: %+v", r0)
	}
	if r0["scanMode"] != "HTTPing" || r0["ipport"] != "1.1.1.1:443" {
		t.Fatalf("scanMode/ipport = %q/%q", r0["scanMode"], r0["ipport"])
	}
	if v, ok := r0["dcCountry"]; ok && v != "" {
		t.Fatalf("NSB 不应有 dcCountry 值: %q", v)
	}

	r1 := rows[1]
	if r1["tls"] != "false" || r1["lossRate"] != "0%" || r1["speed"] != "未测速" {
		t.Fatalf("第二行映射错误: %+v", r1)
	}
	if r1["asnNumber"] != "13335" || r1["asnOrg"] != "-" {
		t.Fatalf("ASN 映射错误: %+v", r1)
	}

	// SpeedText 非空时优先使用。
	if rows[2]["speed"] != "88.88MB/s" {
		t.Fatalf("SpeedText 未优先: %q", rows[2]["speed"])
	}
}

// TestParseHelpers 覆盖排序解析的失败分支。
func TestParseHelpers(t *testing.T) {
	if _, ok := parseSpeedMB("abcMB/s"); ok {
		t.Fatal("非法 speed 应解析失败")
	}
	if _, ok := parseSpeedMB("12MB/s"); !ok {
		t.Fatal("合法 speed 应解析成功")
	}
	if got := parseLatencyMS("noms"); got != math.MaxFloat64 {
		t.Fatalf("非法 latency = %v, want MaxFloat64", got)
	}
}

// TestNSBRowsSpeedColumn 验证 includeSpeed 关闭时 speed 恒 "-"，以及 SpeedText 非空原样保留。
func TestNSBRowsSpeedColumn(t *testing.T) {
	results := []model.IPTestResult{
		{IP: "1.1.1.1", Port: 443, SpeedTested: true, DownloadSpeed: 5, SpeedText: "5MB/s"},
	}
	off := NSBRows(results, model.ScanModeTCPing, false)
	if off[0]["speed"] != "-" {
		t.Fatalf("includeSpeed=false 时 speed = %q, want \"-\"", off[0]["speed"])
	}

	// 非空 SpeedText 原样输出（不 trim，保留首尾空白），与 legacy 一致。
	raw := NSBRows([]model.IPTestResult{
		{IP: "2.2.2.2", Port: 80, SpeedText: "  12.5MB/s  "},
	}, model.ScanModeTCPing, true)
	if raw[0]["speed"] != "  12.5MB/s  " {
		t.Fatalf("SpeedText 被改动: %q", raw[0]["speed"])
	}

	// 纯空白视为空：已测速回退到数值格式。
	blank := NSBRows([]model.IPTestResult{
		{IP: "3.3.3.3", Port: 80, SpeedTested: true, DownloadSpeed: 1.5, SpeedText: "   "},
	}, model.ScanModeTCPing, true)
	if blank[0]["speed"] != "1.50MB/s" {
		t.Fatalf("空白 SpeedText 回退错误: %q", blank[0]["speed"])
	}
}
