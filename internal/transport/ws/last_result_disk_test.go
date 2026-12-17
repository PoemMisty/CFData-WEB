package ws

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/model"
	"github.com/PoemMisty/CFData-WEB/internal/runtimepath"
	"github.com/PoemMisty/CFData-WEB/internal/scan"
)

// removeResultBase 立即删除三份结果 CSV 并登记后续清理，避免同包残留干扰。
//
// 现有 cleanupResultBase 只登记结束时删除；磁盘回退用例依赖“开始时无文件”，
// 故此处先同步删除一次。
func removeResultBase(t *testing.T, base string) {
	t.Helper()
	for _, suffix := range []string{resultFileSuffixScan, resultFileSuffixTest, resultFileSuffixNSB} {
		name := resultCSVFilename(base, suffix)
		_ = os.Remove(runtimepath.Resolve(name))
		cleanupRuntimeFile(t, name)
	}
}

// writeLastResultCSV 按落盘命名规则写入带 UTF-8 BOM 的结果 CSV 并登记清理。
func writeLastResultCSV(t *testing.T, base, suffix string, headers []string, rows [][]string) string {
	t.Helper()
	content, err := encodeCSV(headers, rows, false)
	if err != nil {
		t.Fatalf("编码测试 CSV 失败: %v", err)
	}
	name := resultCSVFilename(base, suffix)
	return writeRuntimeFile(t, name, []byte("\ufeff"+content), 0o644)
}

// resultFileState 是结果文件在查询前后的快照，用于断言磁盘回退不写盘。
type resultFileState struct {
	// data 是文件原始内容。
	data []byte
	// size 是文件字节数。
	size int64
	// modTime 是文件修改时间。
	modTime time.Time
}

// snapshotResultFile 读取并记录结果文件的内容、大小与修改时间。
func snapshotResultFile(t *testing.T, name string) resultFileState {
	t.Helper()
	path := runtimepath.Resolve(name)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("读取测试文件状态失败 %s: %v", name, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取测试文件失败 %s: %v", name, err)
	}
	return resultFileState{data: data, size: info.Size(), modTime: info.ModTime()}
}

// assertResultFileUnchanged 断言查询前后文件内容、大小与修改时间不变。
func assertResultFileUnchanged(t *testing.T, name string, before resultFileState) {
	t.Helper()
	after := snapshotResultFile(t, name)
	if after.size != before.size || !after.modTime.Equal(before.modTime) || !bytes.Equal(after.data, before.data) {
		t.Fatalf("%s 在查询前后发生变化（磁盘回退必须只读）", name)
	}
}

// TestLastResultDiskOfficialFallback 验证官方内存为空时从磁盘恢复 scan/test。
func TestLastResultDiskOfficialFallback(t *testing.T) {
	ctrl := newLastResultController(t)
	cfg := config.Default()
	base := cfg.Output.Export.File
	removeResultBase(t, base)
	writeLastResultCSV(t, base, resultFileSuffixScan, officialScanHeader(), [][]string{
		{"1.1.1.1", "443", "12ms", "HKG", "HK", "HK", "HK"},
	})
	writeLastResultCSV(t, base, resultFileSuffixTest, officialTestHeader(), [][]string{
		{"1.1.1.1", "443", "25%", "5ms", "9ms", "7ms", "5.00MB/s", "HKG", "HK", "HK", "HK"},
	})
	scanName := resultCSVFilename(base, resultFileSuffixScan)
	testName := resultCSVFilename(base, resultFileSuffixTest)
	beforeScan := snapshotResultFile(t, scanName)
	beforeTest := snapshotResultFile(t, testName)

	_, payload := queryLastResultWithStore(t, ctrl, config.NewStore("", cfg), resultModeOfficial)

	// 磁盘回退只读：查询前后文件内容/大小/修改时间不变。
	assertResultFileUnchanged(t, scanName, beforeScan)
	assertResultFileUnchanged(t, testName, beforeTest)

	if !payload.Available {
		t.Fatal("磁盘有数据时 available 应为 true")
	}
	if payload.ScanMode != "" || payload.TestMode != "" {
		t.Fatalf("官方 CSV 无模式列，scanMode/testMode 应为空: %q/%q", payload.ScanMode, payload.TestMode)
	}
	if len(payload.Scans) != 1 || payload.Scans[0].IP != "1.1.1.1" || payload.Scans[0].Port != 443 ||
		payload.Scans[0].DC != "HKG" || payload.Scans[0].DCCountry != "HK" || payload.Scans[0].LatencyStr != "12ms" {
		t.Fatalf("scans 反解析异常: %+v", payload.Scans)
	}
	if len(payload.Tests) != 1 || payload.Tests[0].AvgLatency != "7ms" ||
		payload.Tests[0].LossRate != 0.25 || payload.Tests[0].Speed != "5.00MB/s" {
		t.Fatalf("tests 反解析异常: %+v", payload.Tests)
	}
	assertDiskCSVPayload(t, payload.ScanCSV, resultFileSuffixScan, base, diskOfficialScanMessage, 0, 1)
	assertDiskCSVPayload(t, payload.TestCSV, resultFileSuffixTest, base, diskOfficialTestMessage, 1, 1)

	// 磁盘回退只读文件，不得写入 resultStore 内存。
	snap := ctrl.results.snapshotOfficial()
	if len(snap.scans) != 0 || len(snap.tests) != 0 || snap.scanArtifact.path != "" || snap.testArtifact.path != "" {
		t.Fatalf("磁盘回退不应写入内存: %+v", snap)
	}
}

// assertDiskCSVPayload 断言磁盘回退下发的 CSV 元数据与行列内容。
func assertDiskCSVPayload(
	t *testing.T,
	got *model.CSVCompletePayload,
	suffix, base, message string,
	qualified, rowCount int,
) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s CSV 不应为空", suffix)
	}
	if want := resultCSVFilename(base, suffix); got.File != want {
		t.Fatalf("%s CSV file = %q，期望 %q", suffix, got.File, want)
	}
	if got.Status != "success" || got.Message != message || got.QualifiedCount != qualified {
		t.Fatalf("%s CSV 元数据异常: %+v", suffix, got)
	}
	if len(got.Headers) == 0 || len(got.Rows) != rowCount {
		t.Fatalf("%s CSV 行列异常: headers=%v rows=%v", suffix, got.Headers, got.Rows)
	}
}

// TestLastResultDiskOfficialSingleFile 验证只有 scan 或只有 test 文件时均可独立可用。
func TestLastResultDiskOfficialSingleFile(t *testing.T) {
	cases := []struct {
		name       string
		suffix     string
		headers    []string
		rows       [][]string
		wantScans  bool
		wantTests  bool
		wantQualfd int
	}{
		{
			name:      "scan-only",
			suffix:    resultFileSuffixScan,
			headers:   officialScanHeader(),
			rows:      [][]string{{"1.1.1.1", "443", "10ms", "HKG", "HK", "HK", "HK"}},
			wantScans: true,
		},
		{
			name:       "test-only",
			suffix:     resultFileSuffixTest,
			headers:    officialTestHeader(),
			rows:       [][]string{{"2.2.2.2", "8443", "0%", "1ms", "3ms", "2ms", "8.00MB/s", "SJC", "US", "CA", "SJ"}},
			wantTests:  true,
			wantQualfd: 1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := newLastResultController(t)
			cfg := config.Default()
			base := cfg.Output.Export.File
			removeResultBase(t, base)
			writeLastResultCSV(t, base, tc.suffix, tc.headers, tc.rows)

			_, payload := queryLastResultWithStore(t, ctrl, config.NewStore("", cfg), resultModeOfficial)
			if !payload.Available {
				t.Fatalf("%s 应可用", tc.name)
			}
			if (len(payload.Scans) > 0) != tc.wantScans || (len(payload.Tests) > 0) != tc.wantTests {
				t.Fatalf("%s 结果存在性异常: scans=%d tests=%d", tc.name, len(payload.Scans), len(payload.Tests))
			}
			if tc.wantScans && payload.ScanCSV == nil {
				t.Fatal("scan-only 应携带 scanCsv")
			}
			if tc.wantTests {
				assertDiskCSVPayload(t, payload.TestCSV, resultFileSuffixTest, base, diskOfficialTestMessage, tc.wantQualfd, len(tc.rows))
			}
		})
	}
}

// TestLastResultDiskNSBCompact 验证非标 compact 16 列文件的反解析。
func TestLastResultDiskNSBCompact(t *testing.T) {
	ctrl := newLastResultController(t)
	cfg := config.Default()
	base := cfg.Output.Export.File
	removeResultBase(t, base)
	result := model.IPTestResult{
		IP: "2.2.2.2", Port: 8443, VisitScheme: "https", LossRate: 0.25,
		Latency: "20ms", SpeedText: "9.99MB/s", DownloadSpeed: 9.99, SpeedTested: true,
		OutboundIP: "3.3.3.3", IPType: "IPv4", OriginalInput: "example.com:8443",
		DataCenter: "SJC", LocCode: "US", Region: "California", City: "San Jose",
		ASNNumber: "13335", ASNOrg: "Cloudflare, Inc.",
	}
	writeLastResultCSV(t, base, resultFileSuffixNSB, scan.NSBCSVHeaders(true), [][]string{
		scan.NSBCSVRow(result, true, true, model.ScanModeHTTPing),
	})
	nsbName := resultCSVFilename(base, resultFileSuffixNSB)
	beforeNSB := snapshotResultFile(t, nsbName)

	_, payload := queryLastResultWithStore(t, ctrl, config.NewStore("", cfg), resultModeNSB)

	// 磁盘回退只读：查询前后文件内容/大小/修改时间不变。
	assertResultFileUnchanged(t, nsbName, beforeNSB)

	if !payload.Available || payload.ScanMode != model.ScanModeHTTPing {
		t.Fatalf("非标 compact 回退异常: available=%v scanMode=%q", payload.Available, payload.ScanMode)
	}
	if len(payload.NSB) != 1 {
		t.Fatalf("nsb 条数 = %d，期望 1", len(payload.NSB))
	}
	msg := payload.NSB[0]
	if msg.IP != "2.2.2.2" || msg.Port != "8443" || msg.TLS != "true" || msg.LossRate != "25%" ||
		msg.Speed != "9.99MB/s" || !msg.SpeedQualified || msg.ASNNumber != "13335" ||
		msg.Loc != "US" || msg.VisitScheme != "https" {
		t.Fatalf("nsb 字段异常: %+v", msg)
	}
	assertDiskCSVPayload(t, payload.CSV, resultFileSuffixNSB, base, diskNSBMessage, 1, 1)
}

// TestLastResultDiskNSBFull 验证非标 full 25 列文件、可选字段与未测速语义。
func TestLastResultDiskNSBFull(t *testing.T) {
	ctrl := newLastResultController(t)
	cfg := config.Default()
	base := cfg.Output.Export.File
	removeResultBase(t, base)
	fast := model.IPTestResult{
		IP: "5.5.5.5", Port: 443, VisitScheme: "https", LossRate: 0,
		Latency: "8ms", SpeedText: "12.50MB/s", DownloadSpeed: 12.5, SpeedTested: true,
		OutboundIP: "6.6.6.6", IPType: "IPv6", OriginalInput: "5.5.5.5:443",
		DataCenter: "LAX", LocCode: "US", Region: "California", City: "Los Angeles",
		ASNNumber: "209242", ASNOrg: "Cloudflare, Inc.",
		TLSVersion: "TLS 1.3", SNI: "example.com", HTTPVersion: "HTTP/2",
		Warp: "off", Gateway: "off", RBI: "off", Kex: "X25519", Timestamp: "2026-12-16 10:00:00",
	}
	slow := model.IPTestResult{
		IP: "7.7.7.7", Port: 80, VisitScheme: "http", Latency: "30ms",
		DataCenter: "NRT", LocCode: "JP", Region: "Tokyo", City: "Tokyo",
	}
	writeLastResultCSV(t, base, resultFileSuffixNSB, scan.NSBCSVHeaders(false), [][]string{
		scan.NSBCSVRow(fast, true, false, model.ScanModeTCPing),
		scan.NSBCSVRow(slow, true, false, model.ScanModeTCPing),
	})

	_, payload := queryLastResultWithStore(t, ctrl, config.NewStore("", cfg), resultModeNSB)

	if !payload.Available || payload.ScanMode != model.ScanModeTCPing || len(payload.NSB) != 2 {
		t.Fatalf("非标 full 回退异常: available=%v scanMode=%q nsb=%d", payload.Available, payload.ScanMode, len(payload.NSB))
	}
	if got := payload.NSB[0]; got.TLSVersion != "TLS 1.3" || got.SNI != "example.com" ||
		got.HTTPVersion != "HTTP/2" || got.Kex != "X25519" || got.Timestamp != "2026-12-16 10:00:00" {
		t.Fatalf("full 可选字段反解析异常: %+v", got)
	}
	// 第二行未测速：SpeedText 为空、不合格；“-” ASN 还原为空。
	if got := payload.NSB[1]; got.Speed != "" || got.SpeedQualified || got.ASNNumber != "" || got.ASNOrg != "" {
		t.Fatalf("未测速/占位字段反解析异常: %+v", got)
	}
	assertDiskCSVPayload(t, payload.CSV, resultFileSuffixNSB, base, diskNSBMessage, 1, 2)
}

// TestLastResultMemoryPriorityNoDiskMerge 验证内存有结果时完全不读取磁盘。
func TestLastResultMemoryPriorityNoDiskMerge(t *testing.T) {
	ctrl := newLastResultController(t)
	cfg := config.Default()
	base := cfg.Output.Export.File
	removeResultBase(t, base)
	ctrl.results.setOfficialScan(
		[]model.ScanResult{{IP: "1.1.1.1", Port: 443, DataCenter: "HKG"}},
		model.ScanModeTCPing,
		cfg,
	)
	// 磁盘写入一份不同的旧 test；内存只有 scan，响应不得回填该 test。
	writeLastResultCSV(t, base, resultFileSuffixTest, officialTestHeader(), [][]string{
		{"9.9.9.9", "443", "0%", "1ms", "1ms", "1ms", "1.00MB/s", "XXX", "XX", "XX", "XX"},
	})

	_, payload := queryLastResultWithStore(t, ctrl, config.NewStore("", cfg), resultModeOfficial)

	if !payload.Available || len(payload.Scans) != 1 || payload.Scans[0].IP != "1.1.1.1" {
		t.Fatalf("应以内存 scan 为准: %+v", payload)
	}
	if len(payload.Tests) != 0 || payload.TestCSV != nil {
		t.Fatalf("不得合并磁盘 test: tests=%+v testCsv=%+v", payload.Tests, payload.TestCSV)
	}
}

// TestLastResultDiskUnavailable 验证无文件/空文件/仅表头/坏 CSV/表头不匹配/全坏行。
func TestLastResultDiskUnavailable(t *testing.T) {
	scanHeaders := officialScanHeader()
	testHeaders := officialTestHeader()
	cases := []struct {
		name    string
		mode    string
		suffix  string
		content []byte
	}{
		{name: "official-no-file", mode: resultModeOfficial},
		{name: "official-empty", mode: resultModeOfficial, suffix: resultFileSuffixScan, content: nil},
		{name: "official-header-only", mode: resultModeOfficial, suffix: resultFileSuffixScan,
			content: []byte("\ufeffIP地址,端口号,网络延迟,数据中心,落地区域,地区,城市\n")},
		{name: "official-bad-csv", mode: resultModeOfficial, suffix: resultFileSuffixScan,
			content: []byte("\ufeffIP地址,端口号\n\"unterminated\n")},
		{name: "official-header-mismatch", mode: resultModeOfficial, suffix: resultFileSuffixTest,
			content: []byte("\ufeff" + joinCSV(scanHeaders) + "\n1.1.1.1,443,1ms,HKG,HK,HK,HK\n")},
		{name: "official-all-bad-rows", mode: resultModeOfficial, suffix: resultFileSuffixTest,
			content: []byte("\ufeff" + joinCSV(testHeaders) + "\n,notaport,0%,1ms,1ms,1ms,1.00MB/s,X,X,X,X\n")},
		{name: "nsb-no-file", mode: resultModeNSB},
		{name: "nsb-empty", mode: resultModeNSB, suffix: resultFileSuffixNSB, content: nil},
		{name: "nsb-header-only", mode: resultModeNSB, suffix: resultFileSuffixNSB,
			content: []byte("\ufeff" + joinCSV(scan.NSBCSVHeaders(true)) + "\n")},
		{name: "nsb-missing-key-column", mode: resultModeNSB, suffix: resultFileSuffixNSB,
			content: []byte("\ufeff端口号,网络延迟\n443,10ms\n")},
		{name: "nsb-all-bad-rows", mode: resultModeNSB, suffix: resultFileSuffixNSB,
			content: []byte("\ufeff" + joinCSV(scan.NSBCSVHeaders(true)) + "\n,0,true,0%,TCPing,10ms,-,-,-,-,-,-,-,-,-,-\n")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := newLastResultController(t)
			cfg := config.Default()
			base := cfg.Output.Export.File
			removeResultBase(t, base)
			if tc.suffix != "" {
				writeRuntimeFile(t, resultCSVFilename(base, tc.suffix), tc.content, 0o644)
			}
			_, payload := queryLastResultWithStore(t, ctrl, config.NewStore("", cfg), tc.mode)
			if payload.Available {
				t.Fatalf("%s 不应可用", tc.name)
			}
			if payload.CSV != nil || payload.ScanCSV != nil || payload.TestCSV != nil {
				t.Fatalf("%s 不应携带 CSV: csv=%+v scan=%+v test=%+v", tc.name, payload.CSV, payload.ScanCSV, payload.TestCSV)
			}
		})
	}
}

// joinCSV 用逗号拼接表头（表头不含逗号/引号，仅测试使用）。
func joinCSV(headers []string) string {
	var buf bytes.Buffer
	for i, header := range headers {
		if i > 0 {
			buf.WriteByte(',')
		}
		buf.WriteString(header)
	}
	return buf.String()
}

// TestLastResultDiskCustomExportFile 验证自定义相对名与绝对路径的落盘命名解析。
func TestLastResultDiskCustomExportFile(t *testing.T) {
	cases := []struct {
		name string
		base func(t *testing.T) string
	}{
		{name: "relative", base: func(*testing.T) string { return "custom-out-results" }},
		{name: "absolute", base: func(t *testing.T) string { return filepath.Join(t.TempDir(), "results") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := newLastResultController(t)
			cfg := config.Default()
			cfg.Output.Export.File = tc.base(t)
			removeResultBase(t, cfg.Output.Export.File)
			writeLastResultCSV(t, cfg.Output.Export.File, resultFileSuffixScan, officialScanHeader(), [][]string{
				{"1.1.1.1", "443", "10ms", "HKG", "HK", "HK", "HK"},
			})

			_, payload := queryLastResultWithStore(t, ctrl, config.NewStore("", cfg), resultModeOfficial)
			if !payload.Available {
				t.Fatalf("%s 自定义路径应可用", tc.name)
			}
			assertDiskCSVPayload(t, payload.ScanCSV, resultFileSuffixScan, cfg.Output.Export.File, diskOfficialScanMessage, 0, 1)
		})
	}
}

// TestLastResultDiskZeroMinMBQualified 验证阈值为 0 时按 0.1 重算合格数。
func TestLastResultDiskZeroMinMBQualified(t *testing.T) {
	slowSpeed := "0.05MB/s"

	t.Run("official", func(t *testing.T) {
		ctrl := newLastResultController(t)
		cfg := config.Default()
		cfg.Official.Speed.MinMB = 0
		base := cfg.Output.Export.File
		removeResultBase(t, base)
		writeLastResultCSV(t, base, resultFileSuffixTest, officialTestHeader(), [][]string{
			{"1.1.1.1", "443", "0%", "1ms", "2ms", "1ms", slowSpeed, "HKG", "HK", "HK", "HK"},
		})
		_, payload := queryLastResultWithStore(t, ctrl, config.NewStore("", cfg), resultModeOfficial)
		if payload.TestCSV == nil || payload.TestCSV.QualifiedCount != 0 {
			t.Fatalf("0.05MB/s 在 minMB=0（按 0.1）下应不合格: %+v", payload.TestCSV)
		}
	})

	t.Run("nsb", func(t *testing.T) {
		ctrl := newLastResultController(t)
		cfg := config.Default()
		cfg.NSB.Speed.MinMB = 0
		base := cfg.Output.Export.File
		removeResultBase(t, base)
		result := model.IPTestResult{
			IP: "2.2.2.2", Port: 443, VisitScheme: "https",
			SpeedText: slowSpeed, DownloadSpeed: 0.05, SpeedTested: true,
		}
		writeLastResultCSV(t, base, resultFileSuffixNSB, scan.NSBCSVHeaders(true), [][]string{
			scan.NSBCSVRow(result, true, true, model.ScanModeTCPing),
		})
		_, payload := queryLastResultWithStore(t, ctrl, config.NewStore("", cfg), resultModeNSB)
		if payload.CSV == nil || payload.CSV.QualifiedCount != 0 {
			t.Fatalf("0.05MB/s 在 minMB=0（按 0.1）下应不合格: %+v", payload.CSV)
		}
		if len(payload.NSB) != 1 || payload.NSB[0].SpeedQualified {
			t.Fatalf("nsb SpeedQualified 应为 false: %+v", payload.NSB)
		}
	})
}

// TestLastResultDiskOversizeIgnored 验证超过 64 MiB 的文件被视为不可用。
func TestLastResultDiskOversizeIgnored(t *testing.T) {
	if testing.Short() {
		t.Skip("跳过大文件写入")
	}
	ctrl := newLastResultController(t)
	cfg := config.Default()
	base := cfg.Output.Export.File
	removeResultBase(t, base)
	big := bytes.Repeat([]byte("a"), lastResultDiskMaxBytes+1)
	writeRuntimeFile(t, resultCSVFilename(base, resultFileSuffixScan), big, 0o644)

	_, payload := queryLastResultWithStore(t, ctrl, config.NewStore("", cfg), resultModeOfficial)
	if payload.Available || payload.ScanCSV != nil {
		t.Fatalf("超限文件不应可用: available=%v scanCsv=%+v", payload.Available, payload.ScanCSV)
	}
}

// TestLastResultNilResultStoreDiskFallback 验证 resultStore 为 nil 时仍可磁盘回退。
func TestLastResultNilResultStoreDiskFallback(t *testing.T) {
	cfg := config.Default()
	base := cfg.Output.Export.File
	removeResultBase(t, base)
	writeLastResultCSV(t, base, resultFileSuffixScan, officialScanHeader(), [][]string{
		{"1.1.1.1", "443", "10ms", "HKG", "HK", "HK", "HK"},
	})
	payload := buildLastResultPayload(nil, nil, resultModeOfficial, nil)
	if !payload.Available || payload.ScanCSV == nil {
		t.Fatalf("nil 结果存储应回退磁盘: %+v", payload)
	}
}

// TestLastResultDiskTargetDirectory 验证目标路径为目录时不可用（拒绝非普通文件）。
func TestLastResultDiskTargetDirectory(t *testing.T) {
	ctrl := newLastResultController(t)
	cfg := config.Default()
	base := cfg.Output.Export.File
	removeResultBase(t, base)
	dir := runtimepath.Resolve(resultCSVFilename(base, resultFileSuffixScan))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("创建目录失败: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	_, payload := queryLastResultWithStore(t, ctrl, config.NewStore("", cfg), resultModeOfficial)
	if payload.Available || payload.ScanCSV != nil {
		t.Fatalf("目录应不可用: available=%v scanCsv=%+v", payload.Available, payload.ScanCSV)
	}
}

// TestLastResultDiskOfficialMixedRows 验证官方文件混合有效/非法行时跳过坏行仍可用。
func TestLastResultDiskOfficialMixedRows(t *testing.T) {
	ctrl := newLastResultController(t)
	cfg := config.Default()
	base := cfg.Output.Export.File
	removeResultBase(t, base)
	rows := [][]string{
		{"1.1.1.1", "443", "10ms", "HKG", "HK", "HK", "HK"},
		{"", "443", "10ms", "BAD", "XX", "XX", "XX"},
		{"2.2.2.2", "notaport", "10ms", "BAD", "XX", "XX", "XX"},
		{"3.3.3.3", "8080", "20ms", "SJC", "US", "CA", "SJ"},
	}
	writeLastResultCSV(t, base, resultFileSuffixScan, officialScanHeader(), rows)

	_, payload := queryLastResultWithStore(t, ctrl, config.NewStore("", cfg), resultModeOfficial)
	if !payload.Available || len(payload.Scans) != 2 {
		t.Fatalf("应跳过坏行并保留 2 条有效行: available=%v scans=%+v", payload.Available, payload.Scans)
	}
	if payload.Scans[0].IP != "1.1.1.1" || payload.Scans[1].IP != "3.3.3.3" {
		t.Fatalf("有效行反解析异常: %+v", payload.Scans)
	}
	// CSV 仍下发文件原始数据行（含被跳过的非法行）。
	assertDiskCSVPayload(t, payload.ScanCSV, resultFileSuffixScan, base, diskOfficialScanMessage, 0, len(rows))
}

// TestLastResultMemoryPriorityNSBIgnoresDisk 验证非标内存有结果时不合并磁盘 NSB。
func TestLastResultMemoryPriorityNSBIgnoresDisk(t *testing.T) {
	ctrl := newLastResultController(t)
	cfg := config.Default()
	base := cfg.Output.Export.File
	removeResultBase(t, base)
	ctrl.results.setNSBResults(
		[]model.IPTestResult{{IP: "1.1.1.1", Port: 443, VisitScheme: "https"}},
		model.ScanModeHTTPing,
		cfg,
	)
	// 磁盘写入不同 IP；内存结果优先，响应只来自内存。
	diskOnly := model.IPTestResult{IP: "9.9.9.9", Port: 443, VisitScheme: "https"}
	writeLastResultCSV(t, base, resultFileSuffixNSB, scan.NSBCSVHeaders(true), [][]string{
		scan.NSBCSVRow(diskOnly, true, true, model.ScanModeTCPing),
	})

	_, payload := queryLastResultWithStore(t, ctrl, config.NewStore("", cfg), resultModeNSB)
	if !payload.Available || len(payload.NSB) != 1 || payload.NSB[0].IP != "1.1.1.1" {
		t.Fatalf("应以内存 NSB 为准: %+v", payload)
	}
}

// TestLastResultDiskNSBAccessSchemeWins 验证 full 格式“访问协议”与 TLS 冲突时以其为准。
func TestLastResultDiskNSBAccessSchemeWins(t *testing.T) {
	ctrl := newLastResultController(t)
	cfg := config.Default()
	base := cfg.Output.Export.File
	removeResultBase(t, base)
	headers := scan.NSBCSVHeaders(false)
	row := make([]string, len(headers))
	for i, header := range headers {
		switch header {
		case "IP地址":
			row[i] = "8.8.8.8"
		case "端口号":
			row[i] = "443"
		case "TLS":
			row[i] = "true"
		case "丢包率":
			row[i] = "0%"
		case "扫描方式":
			row[i] = "TCPing"
		case "网络延迟":
			row[i] = "5ms"
		case "访问协议":
			row[i] = "http"
		default:
			row[i] = "-"
		}
	}
	writeLastResultCSV(t, base, resultFileSuffixNSB, headers, [][]string{row})

	_, payload := queryLastResultWithStore(t, ctrl, config.NewStore("", cfg), resultModeNSB)
	if len(payload.NSB) != 1 {
		t.Fatalf("nsb 条数 = %d，期望 1", len(payload.NSB))
	}
	if got := payload.NSB[0]; got.VisitScheme != "http" || got.TLS != "false" {
		t.Fatalf("访问协议应优先于 TLS 列: visitScheme=%q tls=%q", got.VisitScheme, got.TLS)
	}
}

// TestLastResultDiskNoFileCreatesNoFiles 验证无文件查询不会创建任何结果 CSV。
func TestLastResultDiskNoFileCreatesNoFiles(t *testing.T) {
	ctrl := newLastResultController(t)
	cfg := config.Default()
	base := cfg.Output.Export.File
	removeResultBase(t, base)

	_, payload := queryLastResultWithStore(t, ctrl, config.NewStore("", cfg), resultModeOfficial)
	if payload.Available {
		t.Fatalf("无文件时不应可用: %+v", payload)
	}
	for _, suffix := range []string{resultFileSuffixScan, resultFileSuffixTest, resultFileSuffixNSB} {
		name := resultCSVFilename(base, suffix)
		if _, err := os.Stat(runtimepath.Resolve(name)); !os.IsNotExist(err) {
			t.Fatalf("只读查询不应创建 %s（err=%v）", name, err)
		}
	}
}
