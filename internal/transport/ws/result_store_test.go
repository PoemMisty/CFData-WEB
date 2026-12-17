package ws

import (
	"bytes"
	"encoding/csv"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/model"
	"github.com/PoemMisty/CFData-WEB/internal/runtimepath"
	"github.com/PoemMisty/CFData-WEB/internal/scan"
	"github.com/PoemMisty/CFData-WEB/internal/speed"
)

// decodeCSV 用 encoding/csv 解析渲染文本；空文本返回空表头与空行。
//
// 仅测试使用（生产落盘/下发不再需要反解析渲染文本），放在测试文件避免死代码。
func decodeCSV(content string) ([]string, [][]string, error) {
	reader := csv.NewReader(strings.NewReader(content))
	records, err := reader.ReadAll()
	if err != nil {
		return nil, nil, err
	}
	if len(records) == 0 {
		return nil, nil, nil
	}
	rows := make([][]string, len(records)-1)
	copy(rows, records[1:])
	return records[0], rows, nil
}

// nsbSnapshot 返回非标结果状态副本，供测试断言使用。
//
// 仅测试使用（生产代码不应读取内部结果快照）；放在测试文件避免生产 API 暴露。
func (s *resultStore) nsbSnapshot() ([]model.IPTestResult, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]model.IPTestResult(nil), s.nsbResults...), s.nsbScanMode
}

// newCSVTestStore 创建 resultStore；写盘落在运行基准目录，由各用例登记清理。
func newCSVTestStore(t *testing.T) *resultStore {
	t.Helper()
	return newResultStore(nil)
}

// TestResultCSVFilename 覆盖默认名、后缀去重、去目录与扩展名统一。
func TestResultCSVFilename(t *testing.T) {
	cases := []struct {
		name string
		file string
		mode string
		want string
	}{
		{name: "scan-empty", file: "", mode: resultFileSuffixScan, want: "cfdata-scan.csv"},
		{name: "test-empty", file: "", mode: resultFileSuffixTest, want: "cfdata-test.csv"},
		{name: "nsb-empty", file: "", mode: resultFileSuffixNSB, want: "cfdata-nsb.csv"},
		{name: "strip-txt", file: "results.txt", mode: resultFileSuffixScan, want: "results-scan.csv"},
		{name: "strip-dir", file: "/data/dir/results", mode: resultFileSuffixNSB, want: filepath.Join("/data/dir", "results-nsb.csv")},
		{name: "keep-suffix", file: "foo-scan.csv", mode: resultFileSuffixScan, want: "foo-scan.csv"},
		{name: "suffix-before-ext", file: "foo-scan.txt", mode: resultFileSuffixScan, want: "foo-scan.csv"},
		{name: "append-test", file: "foo", mode: resultFileSuffixTest, want: "foo-test.csv"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := resultCSVFilename(tc.file, tc.mode); got != tc.want {
				t.Fatalf("resultCSVFilename(%q,%q) = %q，期望 %q", tc.file, tc.mode, got, tc.want)
			}
		})
	}
}

// TestOfficialScanCSVRawFixedColumns 覆盖官方扫描落盘的固定原始列与 BOM。
//
// 即使 output.export 设置了字段/自定义/IP 类型/行区间，落盘内容也必须保持全部行
// 与固定列，不受导出配置影响。
func TestOfficialScanCSVRawFixedColumns(t *testing.T) {
	store := newCSVTestStore(t)
	cfg := config.Default()
	cfg.Output.Export.File = "official"
	cleanupResultBase(t, cfg.Output.Export.File)
	cfg.Output.Export.Fields = "ip,port,latency,dc"
	cfg.Output.Export.Custom = "备注:测试"
	cfg.Output.Export.IPType = "ipv4"
	cfg.Output.Export.StartRow = 1
	cfg.Output.Export.EndRow = 1
	scans := []model.ScanResult{
		{IP: "1.1.1.1", Port: 443, DataCenter: "HKG", DCCountry: "HK", Region: "HK", City: "HK", LatencyStr: "10ms"},
		{IP: "2001:db8::1", Port: 8443, DataCenter: "SJC", DCCountry: "US", Region: "CA", City: "SJ", LatencyStr: "20ms"},
	}
	artifact := store.setOfficialScan(scans, model.ScanModeTCPing, cfg)

	if artifact.status != "success" || artifact.path != "official-scan.csv" {
		t.Fatalf("扫描 artifact 异常: %+v", artifact)
	}
	wantHeaders := officialScanHeader()
	if strings.Join(artifact.headers, ",") != strings.Join(wantHeaders, ",") {
		t.Fatalf("表头 = %v，期望固定原始列 %v", artifact.headers, wantHeaders)
	}
	// 全部行都要落盘（IP 类型/行区间等导出筛选不得生效）。
	if len(artifact.rows) != 2 {
		t.Fatalf("落盘行数 = %d，期望全部 2 行", len(artifact.rows))
	}
	wantRow := []string{"2001:db8::1", "8443", "20ms", "SJC", "US", "CA", "SJ"}
	if strings.Join(artifact.rows[1], ",") != strings.Join(wantRow, ",") {
		t.Fatalf("第二行 = %v，期望 %v", artifact.rows[1], wantRow)
	}
	data, err := os.ReadFile(runtimepath.Resolve(artifact.path))
	if err != nil {
		t.Fatalf("读取 CSV 失败: %v", err)
	}
	if !bytes.HasPrefix(data, []byte(utf8BOMPrefix)) {
		t.Fatalf("CSV 缺少 UTF-8 BOM: % x", data[:min(len(data), 3)])
	}
	content := strings.TrimPrefix(string(data), utf8BOMPrefix)
	if !strings.Contains(content, strings.Join(wantHeaders, ",")) {
		t.Fatalf("CSV 正文缺少固定表头: %q", content)
	}
	if strings.Contains(content, "备注") {
		t.Fatalf("落盘不应包含导出自定义字段: %q", content)
	}
}

// TestOfficialCSVEmptyHeaderOnly 验证官方两套 CSV 空结果时仅写表头。
func TestOfficialCSVEmptyHeaderOnly(t *testing.T) {
	store := newCSVTestStore(t)
	cfg := config.Default()
	cfg.Output.Export.File = "empty"
	cleanupResultBase(t, cfg.Output.Export.File)

	scan := store.setOfficialScan(nil, model.ScanModeTCPing, cfg)
	if scan.status != "success" || len(scan.rows) != 0 || len(scan.headers) != len(officialScanHeader()) {
		t.Fatalf("空扫描 artifact 异常: %+v", scan)
	}
	if scan.path != "empty-scan.csv" {
		t.Fatalf("空扫描文件名 = %q，期望 empty-scan.csv", scan.path)
	}
	data, err := os.ReadFile(runtimepath.Resolve(scan.path))
	if err != nil {
		t.Fatalf("读取扫描 CSV 失败: %v", err)
	}
	if len(data) <= len(utf8BOMPrefix) {
		t.Fatalf("空扫描 CSV 应仅含表头，实际 %d 字节", len(data))
	}

	test := store.setOfficialTests(nil, model.ScanModeTCPing, cfg)
	if test.status != "success" || len(test.rows) != 0 || len(test.headers) != len(officialTestHeader()) {
		t.Fatalf("空测试 artifact 异常: %+v", test)
	}
	if test.path != "empty-test.csv" {
		t.Fatalf("空测试文件名 = %q，期望 empty-test.csv", test.path)
	}
}

// TestNSBCSVCompactColumns 覆盖非标 compact 16 列与 full 25 列，及速度列显隐规则。
func TestNSBCSVCompactColumns(t *testing.T) {
	store := newCSVTestStore(t)
	// 未测速结果：即使 nsb.speed.limit 为默认 5，速度列也应为 "-"。
	untested := model.IPTestResult{IP: "1.1.1.1", Port: 443, Latency: "10ms", VisitScheme: "https"}

	cfg := config.Default()
	cfg.Output.Export.File = "nsb"
	cleanupResultBase(t, cfg.Output.Export.File)
	cfg.NSB.Compact = true
	compact := store.setNSBResults([]model.IPTestResult{untested}, model.ScanModeTCPing, cfg)
	if len(compact.headers) != 16 || len(compact.rows) != 1 || len(compact.rows[0]) != 16 {
		t.Fatalf("compact 列数异常: headers=%d rows=%d", len(compact.headers), len(compact.rows))
	}
	if compact.rows[0][6] != "-" {
		t.Fatalf("未测速 compact 速度列 = %q，期望 -", compact.rows[0][6])
	}

	// 已测速结果：速度列输出 SpeedText，验证 includeSpeed 仅在存在测速结果时为 true。
	tested := untested
	tested.SpeedTested = true
	tested.SpeedText = "5.00MB/s"
	compact = store.setNSBResults([]model.IPTestResult{tested}, model.ScanModeTCPing, cfg)
	if compact.rows[0][6] != "5.00MB/s" {
		t.Fatalf("已测速 compact 速度列 = %q，期望 5.00MB/s", compact.rows[0][6])
	}

	cfg.NSB.Compact = false
	full := store.setNSBResults([]model.IPTestResult{untested}, model.ScanModeHTTPing, cfg)
	if len(full.headers) != 25 || len(full.rows[0]) != 25 {
		t.Fatalf("full 列数异常: headers=%d row=%d", len(full.headers), len(full.rows[0]))
	}
	if full.rows[0][4] != "HTTPing" {
		t.Fatalf("扫描方式列 = %q，期望 HTTPing", full.rows[0][4])
	}
	if full.rows[0][6] != "-" {
		t.Fatalf("未测速 full 速度列 = %q，期望 -", full.rows[0][6])
	}
}

// TestNSBCSVEmptyHeaderOnly 验证空非标结果仍写出仅表头 CSV。
func TestNSBCSVEmptyHeaderOnly(t *testing.T) {
	store := newCSVTestStore(t)
	cfg := config.Default()
	cfg.Output.Export.File = "nsb-empty"
	cleanupResultBase(t, cfg.Output.Export.File)
	artifact := store.setNSBResults(nil, model.ScanModeTCPing, cfg)
	if artifact.status != "success" || len(artifact.rows) != 0 || len(artifact.headers) != 16 {
		t.Fatalf("空非标 artifact 异常: %+v", artifact)
	}
	data, err := os.ReadFile(runtimepath.Resolve(artifact.path))
	if err != nil {
		t.Fatalf("读取 CSV 失败: %v", err)
	}
	if !bytes.Contains(data, []byte(scan.NSBCSVHeaders(true)[0])) {
		t.Fatalf("空非标 CSV 缺少表头: %q", data)
	}
}

// TestOfficialSpeedMerge 覆盖官方测速按 ip:port 优先、回退 IP、last-wins 与合格数。
func TestOfficialSpeedMerge(t *testing.T) {
	store := newCSVTestStore(t)
	cfg := config.Default()
	cfg.Output.Export.File = "merge"
	cleanupResultBase(t, cfg.Output.Export.File)
	scans := []model.ScanResult{
		{IP: "1.1.1.1", Port: 443, LatencyStr: "10ms"},
		{IP: "2.2.2.2", Port: 443, LatencyStr: "20ms"},
	}
	store.setOfficialScan(scans, model.ScanModeTCPing, cfg)
	store.setOfficialTests([]model.TestResult{
		{IP: "1.1.1.1", Port: 443},
		{IP: "2.2.2.2", Port: 443},
	}, model.ScanModeTCPing, cfg)

	measurements := []speed.Measurement{
		{IP: "1.1.1.1", Port: 443, Tested: true, Text: "1.00MB/s", MBps: 1},
		{IP: "1.1.1.1", Port: 443, Tested: true, Text: "10.00MB/s", MBps: 10, Qualified: true},
		{IP: "2.2.2.2", Port: 9999, Tested: true, Text: "3.00MB/s", MBps: 3, Qualified: true},
		{IP: "9.9.9.9", Port: 443, Tested: false, Text: ""},
	}
	artifact, ok := store.mergeOfficialSpeed(measurements, cfg)
	if !ok || artifact.status != "success" || artifact.message != officialSpeedUpdatedMessage {
		t.Fatalf("官方测速 artifact 异常: ok=%t %+v", ok, artifact)
	}
	if artifact.path != "merge-test.csv" {
		t.Fatalf("测速落盘文件名 = %q，期望 merge-test.csv", artifact.path)
	}
	if artifact.qualifiedCount != 2 {
		t.Fatalf("官方合格数 = %d，期望 2", artifact.qualifiedCount)
	}
	// 原始测试 CSV 的下载速度固定在第 7 列（索引 6）。
	if got := rowValue(artifact.rows, "1.1.1.1", 6); got != "10.00MB/s" {
		t.Fatalf("1.1.1.1 speed = %q，期望 last-wins 10.00MB/s", got)
	}
	if got := rowValue(artifact.rows, "2.2.2.2", 6); got != "3.00MB/s" {
		t.Fatalf("2.2.2.2 未按 IP 回退: %q", got)
	}
}

// TestOfficialScanAndTestWriteSeparateFiles 验证扫描/测试分别落盘为两套独立文件。
//
// - setOfficialScan 只写 <file>-scan.csv，测试 artifact 在新扫描时失效（回退扫描）；
// - setOfficialTests 与 mergeOfficialSpeed 只写 <file>-test.csv；
// - 两套 artifact 各自保留表头与行，互不覆盖。
func TestOfficialScanAndTestWriteSeparateFiles(t *testing.T) {
	store := newCSVTestStore(t)
	cfg := config.Default()
	cfg.Output.Export.File = "two"
	cleanupResultBase(t, cfg.Output.Export.File)
	scans := []model.ScanResult{{IP: "1.1.1.1", Port: 443, LatencyStr: "10ms"}}

	scanArtifact := store.setOfficialScan(scans, model.ScanModeTCPing, cfg)
	if scanArtifact.path != "two-scan.csv" {
		t.Fatalf("扫描文件名 = %q，期望 two-scan.csv", scanArtifact.path)
	}
	if got := rowValue(scanArtifact.rows, "1.1.1.1", 2); got != "10ms" {
		t.Fatalf("扫描 CSV 延迟 = %q，期望 10ms", got)
	}

	testArtifact := store.setOfficialTests([]model.TestResult{
		{IP: "1.1.1.1", Port: 443, MinLatency: 5 * time.Millisecond, MaxLatency: 9 * time.Millisecond, AvgLatency: 7 * time.Millisecond, LossRate: 0.1, Speed: "3.00MB/s"},
	}, model.ScanModeHTTPing, cfg)
	if testArtifact.path != "two-test.csv" {
		t.Fatalf("测试文件名 = %q，期望 two-test.csv", testArtifact.path)
	}
	// 测试原始列：丢包率(索引2)、最小/最大/平均延迟(3/4/5)、下载速度(6)。
	if got := rowValue(testArtifact.rows, "1.1.1.1", 2); got != "10%" {
		t.Fatalf("测试 CSV 丢包率 = %q，期望 10%%", got)
	}
	if got := rowValue(testArtifact.rows, "1.1.1.1", 3); got != "5ms" {
		t.Fatalf("测试 CSV 最小延迟 = %q，期望 5ms", got)
	}
	if got := rowValue(testArtifact.rows, "1.1.1.1", 5); got != "7ms" {
		t.Fatalf("测试 CSV 平均延迟 = %q，期望 7ms", got)
	}
	// latestArtifact 优先测试 artifact。
	latest, ok := store.latestArtifact()
	if !ok || latest.path != "two-test.csv" {
		t.Fatalf("latest 应优先测试 CSV: %+v", latest)
	}

	// 测速重写只改测试文件。
	merged, ok := store.mergeOfficialSpeed([]speed.Measurement{
		{IP: "1.1.1.1", Port: 443, Tested: true, Text: "5.00MB/s", MBps: 5},
	}, cfg)
	if !ok || merged.path != "two-test.csv" {
		t.Fatalf("测速应重写测试 CSV: ok=%t %+v", ok, merged)
	}
	if got := rowValue(merged.rows, "1.1.1.1", 6); got != "5.00MB/s" {
		t.Fatalf("测速重写 speed = %q，期望 5.00MB/s", got)
	}

	// 新扫描只写扫描文件，并让上一轮测试 artifact 失效（latest 回退扫描）。
	rescan := store.setOfficialScan(scans, model.ScanModeTCPing, cfg)
	if rescan.path != "two-scan.csv" {
		t.Fatalf("重新扫描文件名 = %q，期望 two-scan.csv", rescan.path)
	}
	latest, ok = store.latestArtifact()
	if !ok || latest.path != "two-scan.csv" {
		t.Fatalf("新扫描后 latest 应回退扫描 CSV: %+v", latest)
	}
	// 已落盘的测试文件本身不删除。
	if _, err := os.Stat(runtimepath.Resolve("two-test.csv")); err != nil {
		t.Fatalf("已落盘的测试文件不应被删除: %v", err)
	}
}

// TestOfficialScanWriteFailureDropsStaleTestArtifact 验证新扫描写盘失败时 latestArtifact
// 回退到上一份扫描 artifact，而不是已随新扫描失效的旧 test artifact。
func TestOfficialScanWriteFailureDropsStaleTestArtifact(t *testing.T) {
	store := newCSVTestStore(t)
	cfg := config.Default()
	cfg.Output.Export.File = "stale"
	cleanupResultBase(t, cfg.Output.Export.File)

	scanArtifact := store.setOfficialScan([]model.ScanResult{{IP: "1.1.1.1", Port: 443, LatencyStr: "10ms"}}, model.ScanModeTCPing, cfg)
	if scanArtifact.path != "stale-scan.csv" || scanArtifact.status != "success" {
		t.Fatalf("预置扫描 artifact 失败: %+v", scanArtifact)
	}
	testArtifact := store.setOfficialTests([]model.TestResult{{IP: "1.1.1.1", Port: 443}}, model.ScanModeTCPing, cfg)
	if testArtifact.path != "stale-test.csv" || testArtifact.status != "success" {
		t.Fatalf("预置测试 artifact 失败: %+v", testArtifact)
	}
	if latest, ok := store.latestArtifact(); !ok || latest.path != "stale-test.csv" {
		t.Fatalf("预置后 latest 应为测试 artifact: %+v", latest)
	}

	// 新扫描写盘失败：应清空已失效的 test 引用并回退到上一份 scan artifact。
	store.writeFile = func(string, string, string) (string, error) {
		return "", errors.New("disk full")
	}
	failed := store.setOfficialScan([]model.ScanResult{{IP: "2.2.2.2", Port: 443, LatencyStr: "20ms"}}, model.ScanModeTCPing, cfg)
	if failed.status != "failed" || failed.path != "" {
		t.Fatalf("新扫描写失败应返回 failed artifact: %+v", failed)
	}
	latest, ok := store.latestArtifact()
	if !ok || latest.path != "stale-scan.csv" || latest.status != "success" {
		t.Fatalf("写失败应回退上一份扫描 artifact 而非过期测试: %+v", latest)
	}
}

// TestOfficialSpeedSkipsWithoutTests 验证无详细测试时官方测速不重写扫描 CSV。
func TestOfficialSpeedSkipsWithoutTests(t *testing.T) {
	store := newCSVTestStore(t)
	cfg := config.Default()
	cfg.Output.Export.File = "scan-only"
	cleanupResultBase(t, cfg.Output.Export.File)
	store.setOfficialScan([]model.ScanResult{{IP: "1.1.1.1", Port: 443, LatencyStr: "10ms"}}, model.ScanModeTCPing, cfg)
	previous, ok := store.latestArtifact()
	if !ok {
		t.Fatal("扫描后应有 artifact")
	}
	if _, merged := store.mergeOfficialSpeed([]speed.Measurement{{IP: "1.1.1.1", Port: 443, Tested: true, Text: "5.00MB/s"}}, cfg); merged {
		t.Fatal("无详细测试时不应重写")
	}
	latest, ok := store.latestArtifact()
	if !ok || latest.path != previous.path || latest.message != previous.message {
		t.Fatalf("最近 artifact 不应变化: before=%+v after=%+v", previous, latest)
	}
}

// TestNSBSpeedMergeStatuses 覆盖非标测速合并与 failed/partial/success 状态。
func TestNSBSpeedMergeStatuses(t *testing.T) {
	cases := []struct {
		name      string
		limit     int
		results   []model.IPTestResult
		measured  []speed.Measurement
		wantState string
		wantMsg   string
		wantQual  int
	}{
		{
			name:      "success",
			limit:     1,
			results:   []model.IPTestResult{{IP: "1.1.1.1", Port: 443}},
			measured:  []speed.Measurement{{IP: "1.1.1.1", Port: 443, Tested: true, Text: "10.00MB/s", MBps: 10, Qualified: true}},
			wantState: "success",
			wantMsg:   nsbSpeedSuccessMessage,
			wantQual:  1,
		},
		{
			name:      "partial",
			limit:     5,
			results:   []model.IPTestResult{{IP: "1.1.1.1", Port: 443}},
			measured:  []speed.Measurement{{IP: "1.1.1.1", Port: 443, Tested: true, Text: "10.00MB/s", MBps: 10, Qualified: true}},
			wantState: "partial",
			wantMsg:   nsbSpeedPartialMessage,
			wantQual:  1,
		},
		{
			name:      "failed",
			limit:     5,
			results:   []model.IPTestResult{{IP: "1.1.1.1", Port: 443}},
			measured:  []speed.Measurement{{IP: "1.1.1.1", Port: 443, Tested: false}},
			wantState: "failed",
			wantMsg:   nsbSpeedFailedMessage,
			wantQual:  0,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := newCSVTestStore(t)
			cfg := config.Default()
			cfg.Output.Export.File = "nsb-merge"
			cleanupResultBase(t, cfg.Output.Export.File)
			cfg.NSB.Speed.Limit = tc.limit
			store.setNSBResults(tc.results, model.ScanModeTCPing, cfg)
			artifact, ok := store.mergeNSBSpeed(tc.measured, cfg)
			if !ok {
				t.Fatal("有内存结果时 mergeNSBSpeed 应写盘")
			}
			if artifact.status != tc.wantState || artifact.message != tc.wantMsg || artifact.qualifiedCount != tc.wantQual {
				t.Fatalf("状态异常: %+v", artifact)
			}
			results, _ := store.nsbSnapshot()
			if tc.wantQual == 1 {
				if !results[0].SpeedTested || !results[0].SpeedQualified || results[0].SpeedText != "10.00MB/s" || results[0].DownloadSpeed != 10 {
					t.Fatalf("合并字段异常: %+v", results[0])
				}
			}
		})
	}
}

// TestNSBSingleSpeedRecomputesQualified 验证单点测速按文本重算合格标记。
//
// speed/start 的 Measurement.Qualified 恒为 false；合并时应按 Text 与 minMB 重算，
// 而非直接采用 Qualified，否则成功单点会被误判为不合格。
func TestNSBSingleSpeedRecomputesQualified(t *testing.T) {
	cases := []struct {
		name      string
		text      string
		minMB     float64
		wantQual  bool
		wantState string
	}{
		{name: "above-threshold", text: "2.00MB/s", minMB: 1, wantQual: true, wantState: "success"},
		{name: "below-threshold", text: "0.50MB/s", minMB: 1, wantQual: false, wantState: "failed"},
		{name: "zero-min-fallback", text: "0.20MB/s", minMB: 0, wantQual: true, wantState: "success"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := newCSVTestStore(t)
			cfg := config.Default()
			cfg.Output.Export.File = "nsb-single"
			cleanupResultBase(t, cfg.Output.Export.File)
			cfg.NSB.Speed.Limit = 1
			cfg.NSB.Speed.MinMB = tc.minMB
			store.setNSBResults([]model.IPTestResult{{IP: "1.1.1.1", Port: 443}}, model.ScanModeTCPing, cfg)
			// 单点测速 Measurement.Qualified 恒为 false，此处显式保持默认零值。
			artifact, ok := store.mergeNSBSpeed([]speed.Measurement{{
				IP: "1.1.1.1", Port: 443, Tested: true, MBps: 2, Text: tc.text,
			}}, cfg)
			if !ok {
				t.Fatal("有内存结果时 mergeNSBSpeed 应写盘")
			}
			if artifact.status != tc.wantState {
				t.Fatalf("状态 = %q，期望 %q（artifact=%+v）", artifact.status, tc.wantState, artifact)
			}
			results, _ := store.nsbSnapshot()
			if len(results) != 1 || !results[0].SpeedTested {
				t.Fatalf("测速结果未合并: %+v", results)
			}
			if results[0].SpeedQualified != tc.wantQual {
				t.Fatalf("SpeedQualified = %t，期望 %t", results[0].SpeedQualified, tc.wantQual)
			}
		})
	}
}

// TestLatestArtifactSwitchesMode 验证 latestMode 随最近成功写盘来源切换。
func TestLatestArtifactSwitchesMode(t *testing.T) {
	store := newCSVTestStore(t)
	cfg := config.Default()
	cfg.Output.Export.File = "switch"
	cleanupResultBase(t, cfg.Output.Export.File)
	official := store.setOfficialScan(nil, model.ScanModeTCPing, cfg)
	latest, ok := store.latestArtifact()
	if !ok || latest.path != official.path {
		t.Fatalf("官方 latest 异常: %+v", latest)
	}
	nsb := store.setNSBResults(nil, model.ScanModeTCPing, cfg)
	latest, ok = store.latestArtifact()
	if !ok || latest.path != nsb.path || !strings.HasSuffix(latest.path, "-nsb.csv") {
		t.Fatalf("非标 latest 异常: %+v", latest)
	}
}

// TestResultStoreWriteFailureKeepsPrevious 验证写失败不覆盖上一份成功 artifact。
func TestResultStoreWriteFailureKeepsPrevious(t *testing.T) {
	store := newCSVTestStore(t)
	var logs []string
	store.logf = func(format string, args ...any) { logs = append(logs, format) }
	cfg := config.Default()
	cfg.Output.Export.File = "keep"
	cleanupResultBase(t, cfg.Output.Export.File)
	previous := store.setOfficialScan([]model.ScanResult{{IP: "1.1.1.1", Port: 443, LatencyStr: "10ms"}}, model.ScanModeTCPing, cfg)
	if previous.status != "success" {
		t.Fatalf("预置成功 artifact 失败: %+v", previous)
	}
	store.writeFile = func(string, string, string) (string, error) {
		return "", errors.New("disk full")
	}
	failed := store.setNSBResults([]model.IPTestResult{{IP: "2.2.2.2", Port: 443}}, model.ScanModeTCPing, cfg)
	if failed.status != "failed" || failed.path != "" || failed.message != resultCSVWriteFailedMessage {
		t.Fatalf("失败 artifact 异常: %+v", failed)
	}
	latest, ok := store.latestArtifact()
	if !ok || latest.path != previous.path || latest.status != "success" {
		t.Fatalf("写失败应保留上一份成功 artifact: %+v", latest)
	}
	if len(logs) == 0 {
		t.Fatal("写失败应经 logf 记录")
	}
}

// TestNSBSpeedMergeSkipsWithoutResults 验证无内存结果且无已测项时跳过写盘。
//
// 场景：服务重启后内存结果为空，批量仅返回未测项；此时不应把已有磁盘 CSV
// 覆盖成仅表头。
func TestNSBSpeedMergeSkipsWithoutResults(t *testing.T) {
	store := newCSVTestStore(t)
	cfg := config.Default()
	cfg.Output.Export.File = "keep-nsb"
	cleanupResultBase(t, cfg.Output.Export.File)
	path := writeRuntimeFile(t, resultCSVFilename(cfg.Output.Export.File, resultModeNSB), []byte("existing\n"), 0o644)
	artifact, ok := store.mergeNSBSpeed([]speed.Measurement{{IP: "1.1.1.1", Port: 443, Tested: false}}, cfg)
	if ok || artifact.path != "" {
		t.Fatalf("无内存结果且无已测项应跳过: ok=%t %+v", ok, artifact)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取磁盘 CSV 失败: %v", err)
	}
	if string(data) != "existing\n" {
		t.Fatalf("磁盘 CSV 不应被覆盖: %q", data)
	}
}

// TestNSBSpeedMergeSkipsEmptyMemoryWithTested 验证内存结果为空但测量含已测项时仍跳过写盘。
//
// mergeNSBMeasurements 只更新既有行、无法追加；若放任写盘会把磁盘已有 CSV 覆盖成
// 仅表头（后端重启后前端仍持有目标直接发起 NSB 测速即可触发）。因此必须无条件返回
// ok=false，与官方 mergeOfficialSpeed 对称。
func TestNSBSpeedMergeSkipsEmptyMemoryWithTested(t *testing.T) {
	store := newCSVTestStore(t)
	cfg := config.Default()
	cfg.Output.Export.File = "empty-mem"
	cleanupResultBase(t, cfg.Output.Export.File)
	path := writeRuntimeFile(t, resultCSVFilename(cfg.Output.Export.File, resultModeNSB), []byte("existing\n"), 0o644)
	artifact, ok := store.mergeNSBSpeed([]speed.Measurement{{
		IP: "1.1.1.1", Port: 443, Tested: true, MBps: 10, Text: "10.00MB/s", Qualified: true,
	}}, cfg)
	if ok || artifact.path != "" {
		t.Fatalf("内存为空时即便含已测项也应跳过: ok=%t %+v", ok, artifact)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取磁盘 CSV 失败: %v", err)
	}
	if string(data) != "existing\n" {
		t.Fatalf("磁盘 CSV 不应被覆盖: %q", data)
	}
	results, _ := store.nsbSnapshot()
	if len(results) != 0 {
		t.Fatalf("不应追加测速结果: %+v", results)
	}
}

// TestRenderNSBContentFixedColumnsAndFilter 验证非标重渲染保持 legacy 列集并只按数值过滤行。
func TestRenderNSBContentFixedColumnsAndFilter(t *testing.T) {
	cfg := config.Default()
	cfg.NSB.Compact = false
	latency := 20
	cfg.Output.Export.LatencyMax = &latency
	results := []model.IPTestResult{
		{IP: "1.1.1.1", Port: 443, Latency: "10ms"},
		{IP: "2.2.2.2", Port: 443, Latency: "50ms"},
	}
	content, err := renderNSBContent(cfg, results, model.ScanModeTCPing)
	if err != nil {
		t.Fatalf("renderNSBContent 失败: %v", err)
	}
	headers, rows, err := decodeCSV(content)
	if err != nil {
		t.Fatalf("decodeCSV 失败: %v", err)
	}
	wantHeaders := scan.NSBCSVHeaders(cfg.NSB.Compact)
	if len(headers) != len(wantHeaders) {
		t.Fatalf("列数 = %d, want %d（固定 legacy 列集）", len(headers), len(wantHeaders))
	}
	if len(rows) != 1 || rows[0][0] != "1.1.1.1" {
		t.Fatalf("数值过滤结果异常: %+v", rows)
	}
}

// TestRenderOfficialScanOnlyIgnoresLossSpeed 验证上传重渲染在仅有扫描结果时忽略丢包/网速过滤。
//
// 扫描行不含丢包/网速字段；若上传重渲染不清空这两个阈值，MatchNumeric 会把全部
// 行丢弃。落盘原始 CSV 不参与过滤（见 TestOfficialScanCSVRawFixedColumns）。
func TestRenderOfficialScanOnlyIgnoresLossSpeed(t *testing.T) {
	cfg := config.Default()
	loss := 0.0
	speed := 1.0
	cfg.Output.Export.LossMax = &loss
	cfg.Output.Export.SpeedMin = &speed
	scans := []model.ScanResult{
		{IP: "1.1.1.1", Port: 443, LatencyStr: "10ms"},
		{IP: "2.2.2.2", Port: 443, LatencyStr: "20ms"},
	}

	store := newCSVTestStore(t)
	cfg.Output.Export.File = "scan-only-loss"
	cleanupResultBase(t, cfg.Output.Export.File)
	store.setOfficialScan(scans, model.ScanModeTCPing, cfg)
	content, ok := store.renderLatest(cfg)
	if !ok || !strings.Contains(content, "1.1.1.1") || !strings.Contains(content, "2.2.2.2") {
		t.Fatalf("renderLatest 扫描-only 结果异常: ok=%v content=%q", ok, content)
	}
}

// rowValue 查找首列为 ip 的行并返回指定列；未找到返回空串。
func rowValue(rows [][]string, ip string, column int) string {
	for _, row := range rows {
		if len(row) > column && row[0] == ip {
			return row[column]
		}
	}
	return ""
}

// TestEncodeCSVRawAndSanitized 验证落盘原始 CSV 不转义、上传内容按需转义。
func TestEncodeCSVRawAndSanitized(t *testing.T) {
	headers := []string{"列"}
	rows := [][]string{
		{"=cmd"}, {"+cmd"}, {"-cmd"}, {"@cmd"}, {"\t="}, {"\r="}, {"-"}, {"-1.5"}, {"+1"}, {""},
	}

	raw, err := encodeCSV(headers, rows, false)
	if err != nil {
		t.Fatalf("encodeCSV(raw) 失败: %v", err)
	}
	if !strings.Contains(raw, "\n=cmd\n") || strings.Contains(raw, "'=cmd") {
		t.Fatalf("原始路径不应转义: %q", raw)
	}

	sanitized, err := encodeCSV(headers, rows, true)
	if err != nil {
		t.Fatalf("encodeCSV(sanitized) 失败: %v", err)
	}
	for _, want := range []string{"'=cmd", "'+cmd", "'-cmd", "'@cmd", "'\t=", "'\r=", "\n-\n", "\n-1.5\n", "'+1"} {
		if !strings.Contains(sanitized, want) {
			t.Fatalf("转义路径缺少 %q: %q", want, sanitized)
		}
	}
}

// TestRenderNSBContentSanitizesFormula 验证非标上传回退内容套用公式注入转义。
func TestRenderNSBContentSanitizesFormula(t *testing.T) {
	cfg := config.Default()
	content, err := renderNSBContent(cfg, []model.IPTestResult{{IP: "=cmd", Port: 443}}, model.ScanModeTCPing)
	if err != nil {
		t.Fatalf("renderNSBContent 失败: %v", err)
	}
	if !strings.Contains(content, "'=cmd") {
		t.Fatalf("非标上传内容应转义: %q", content)
	}
}
