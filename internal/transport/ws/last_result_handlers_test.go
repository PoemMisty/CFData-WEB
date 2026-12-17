package ws

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/model"
)

// registerLastResultForTest 注册 result/ 处理器并返回注册表；失败即终止测试。
//
// store 为 nil 时表示磁盘回退使用 config.Default()。
func registerLastResultForTest(
	t *testing.T,
	ctrl *TaskController,
	store *config.Store,
	logf func(string, ...any),
) *Registry {
	t.Helper()
	reg := NewRegistry()
	if err := RegisterLastResultHandlers(reg, ctrl, store, logf); err != nil {
		t.Fatalf("注册 result 处理器失败: %v", err)
	}
	return reg
}

// newLastResultController 在隔离运行基准目录构造带结果存储的控制器，避免写盘污染仓库。
func newLastResultController(t *testing.T) *TaskController {
	t.Helper()
	cleanupResultBase(t, config.Default().Output.Export.File)
	return NewTaskController(nil, nil, nil, nil)
}

// queryLastResult 通过真实 WS 握手发送 result/last_query 并返回下行负载。
//
// 使用 nil 配置存储（磁盘回退按 config.Default()）。
func queryLastResult(t *testing.T, ctrl *TaskController, mode string) (Envelope, lastResultPayload) {
	t.Helper()
	return queryLastResultWithStore(t, ctrl, nil, mode)
}

// queryLastResultWithStore 使用指定配置存储发送 result/last_query 并返回下行负载。
func queryLastResultWithStore(
	t *testing.T,
	ctrl *TaskController,
	store *config.Store,
	mode string,
) (Envelope, lastResultPayload) {
	t.Helper()
	ts, _ := startServer(t, Options{Registry: registerLastResultForTest(t, ctrl, store, nil)})
	conn := dialWS(t, ts)
	writeRaw(t, conn, `{"v":2,"type":"result/last_query","id":"last-1","data":{"mode":"`+mode+`"}}`)
	env := readEnvelope(t, conn)
	if env.Type != TypeResultLast {
		t.Fatalf("type = %q，期望 %q", env.Type, TypeResultLast)
	}
	if env.ID != "last-1" {
		t.Fatalf("id = %q，期望回显 last-1", env.ID)
	}
	var payload lastResultPayload
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		t.Fatalf("解析 result/last 失败: %v", err)
	}
	return env, payload
}

// TestLastResultOfficialWithScansAndTests 验证官方同时存在扫描/测试时的响应内容。
func TestLastResultOfficialWithScansAndTests(t *testing.T) {
	ctrl := newLastResultController(t)
	cfg := config.Default()
	scans := []model.ScanResult{
		{IP: "1.1.1.1", Port: 443, DataCenter: "HKG", DCCountry: "HK", Region: "HK", City: "HK", LatencyStr: "12ms"},
	}
	tests := []model.TestResult{
		{IP: "1.1.1.1", Port: 443, DataCenter: "HKG", MinLatency: 5 * time.Millisecond, MaxLatency: 9 * time.Millisecond, AvgLatency: 7 * time.Millisecond, LossRate: 0.1, Speed: "3.00MB/s"},
	}
	ctrl.results.setOfficialScan(scans, model.ScanModeTCPing, cfg)
	ctrl.results.setOfficialTests(tests, model.ScanModeHTTPing, cfg)

	_, payload := queryLastResult(t, ctrl, resultModeOfficial)

	if payload.Mode != resultModeOfficial {
		t.Fatalf("mode = %q，期望 official", payload.Mode)
	}
	if !payload.Available {
		t.Fatal("available 应为 true")
	}
	if payload.ScanMode != model.ScanModeTCPing || payload.TestMode != model.ScanModeHTTPing {
		t.Fatalf("scanMode/testMode 异常: %q/%q", payload.ScanMode, payload.TestMode)
	}
	if len(payload.Scans) != 1 || payload.Scans[0].IP != "1.1.1.1" || payload.Scans[0].DC != "HKG" {
		t.Fatalf("scans 异常: %+v", payload.Scans)
	}
	if len(payload.Tests) != 1 || payload.Tests[0].IP != "1.1.1.1" || payload.Tests[0].AvgLatency != "7ms" {
		t.Fatalf("tests 异常: %+v", payload.Tests)
	}
	if payload.ScanCSV == nil || payload.ScanCSV.File == "" {
		t.Fatalf("scanCsv 应携带成功文件名: %+v", payload.ScanCSV)
	}
	if payload.TestCSV == nil || payload.TestCSV.File == "" {
		t.Fatalf("testCsv 应携带成功文件名: %+v", payload.TestCSV)
	}
	if payload.CSV != nil {
		t.Fatalf("官方响应不应使用单套 csv: %+v", payload.CSV)
	}
	if payload.NSB != nil {
		t.Fatalf("官方响应不应携带 nsb: %+v", payload.NSB)
	}
}

// TestLastResultNSB 验证非标响应内容（结果、扫描方式与 CSV）。
func TestLastResultNSB(t *testing.T) {
	ctrl := newLastResultController(t)
	cfg := config.Default()
	results := []model.IPTestResult{
		{IP: "2.2.2.2", Port: 8443, DataCenter: "SJC", Latency: "20ms", VisitScheme: "https"},
	}
	ctrl.results.setNSBResults(results, model.ScanModeHTTPing, cfg)

	_, payload := queryLastResult(t, ctrl, resultModeNSB)

	if payload.Mode != resultModeNSB || !payload.Available {
		t.Fatalf("非标响应异常: mode=%q available=%v", payload.Mode, payload.Available)
	}
	if payload.ScanMode != model.ScanModeHTTPing {
		t.Fatalf("scanMode = %q，期望 httping", payload.ScanMode)
	}
	if len(payload.NSB) != 1 || payload.NSB[0].IP != "2.2.2.2" || payload.NSB[0].Port != "8443" || payload.NSB[0].TLS != "true" {
		t.Fatalf("nsb 异常: %+v", payload.NSB)
	}
	if payload.CSV == nil || payload.CSV.File == "" {
		t.Fatalf("csv 应携带成功文件名: %+v", payload.CSV)
	}
	if payload.Scans != nil || payload.Tests != nil {
		t.Fatalf("非标响应不应携带官方字段: scans=%+v tests=%+v", payload.Scans, payload.Tests)
	}
}

// TestLastResultEmpty 验证无结果时 available=false 且不携带 csv。
func TestLastResultEmpty(t *testing.T) {
	ctrl := newLastResultController(t)
	removeResultBase(t, config.Default().Output.Export.File)
	for _, mode := range []string{resultModeOfficial, resultModeNSB} {
		_, payload := queryLastResult(t, ctrl, mode)
		if payload.Available {
			t.Fatalf("%s 无结果时 available 应为 false", mode)
		}
		if payload.CSV != nil || payload.ScanCSV != nil || payload.TestCSV != nil {
			t.Fatalf("%s 无结果时不应携带 CSV: csv=%+v scan=%+v test=%+v", mode, payload.CSV, payload.ScanCSV, payload.TestCSV)
		}
	}
}

// TestLastResultZeroHitOmitsCSV 验证“仅有仅表头 CSV、无内存结果”时不下发 csv。
//
// 零命中扫描仍会写仅表头 CSV 并更新 artifact.path，但 available 按内存结果条数
// 判定为 false；协议要求此时省略 csv，避免前端误以为存在可展示的结果。
func TestLastResultZeroHitOmitsCSV(t *testing.T) {
	ctrl := newLastResultController(t)
	removeResultBase(t, config.Default().Output.Export.File)
	ctrl.results.mu.Lock()
	ctrl.results.officialScanArtifact = resultArtifact{
		path:    "empty-scan.csv",
		headers: []string{"IP地址"},
		status:  "success",
	}
	ctrl.results.officialTestArtifact = resultArtifact{
		path:    "empty-test.csv",
		headers: []string{"IP地址"},
		status:  "success",
	}
	ctrl.results.nsbArtifact = resultArtifact{
		path:    "empty-nsb.csv",
		headers: []string{"IP地址"},
		status:  "success",
	}
	ctrl.results.mu.Unlock()

	for _, mode := range []string{resultModeOfficial, resultModeNSB} {
		_, payload := queryLastResult(t, ctrl, mode)
		if payload.Available {
			t.Fatalf("%s 零命中时 available 应为 false", mode)
		}
		if payload.CSV != nil || payload.ScanCSV != nil || payload.TestCSV != nil {
			t.Fatalf("%s 零命中时不应携带 CSV: csv=%+v scan=%+v test=%+v", mode, payload.CSV, payload.ScanCSV, payload.TestCSV)
		}
	}
}

// TestLastResultInvalidModeNoDownlink 验证缺失/非法 mode 不发送任何下行帧。
func TestLastResultInvalidModeNoDownlink(t *testing.T) {
	cases := []struct {
		name string
		data string
	}{
		{name: "缺失 data", data: ""},
		{name: "null", data: `null`},
		{name: "空对象", data: `{}`},
		{name: "非法 mode", data: `{"mode":"bogus"}`},
		{name: "mode 非字符串", data: `{"mode":123}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := newLastResultController(t)
			ts, _ := startServer(t, Options{Registry: registerLastResultForTest(t, ctrl, nil, nil)})
			conn := dialWS(t, ts)
			envelope := `{"v":2,"type":"result/last_query","id":"bad"`
			if tc.data != "" {
				envelope += `,"data":` + tc.data
			}
			envelope += `}`
			writeRaw(t, conn, envelope)

			readCtx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			if _, _, err := conn.Read(readCtx); err == nil {
				t.Fatal("非法 mode 不应收到下行")
			} else if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("读取错误 = %v，期望读取超时（说明确实无下行）", err)
			}
		})
	}
}

// TestLastResultSnapshotsAreCopies 验证快照返回的是深拷贝，修改不影响内部状态。
func TestLastResultSnapshotsAreCopies(t *testing.T) {
	ctrl := newLastResultController(t)
	cfg := config.Default()
	ctrl.results.setOfficialScan(
		[]model.ScanResult{{IP: "1.1.1.1", DataCenter: "HKG", LatencyStr: "10ms"}},
		model.ScanModeTCPing,
		cfg,
	)
	ctrl.results.setNSBResults(
		[]model.IPTestResult{{IP: "2.2.2.2", Port: 443, Latency: "20ms"}},
		model.ScanModeTCPing,
		cfg,
	)

	official := ctrl.results.snapshotOfficial()
	official.scans[0].IP = "mutated"
	official.scanArtifact.headers = append(official.scanArtifact.headers, "mutated")
	if len(official.scanArtifact.rows) > 0 {
		official.scanArtifact.rows[0][0] = "mutated"
	}
	nsb := ctrl.results.snapshotNSB()
	nsb.results[0].IP = "mutated"

	officialAgain := ctrl.results.snapshotOfficial()
	if officialAgain.scans[0].IP != "1.1.1.1" {
		t.Fatalf("官方扫描副本被泄漏修改: %q", officialAgain.scans[0].IP)
	}
	for _, header := range officialAgain.scanArtifact.headers {
		if header == "mutated" {
			t.Fatal("官方扫描 CSV 表头被泄漏修改")
		}
	}
	nsbAgain := ctrl.results.snapshotNSB()
	if nsbAgain.results[0].IP != "2.2.2.2" {
		t.Fatalf("非标结果副本被泄漏修改: %q", nsbAgain.results[0].IP)
	}
}

// TestRegisterLastResultHandlersValidation 验证 nil 参数与重复注册返回错误。
//
// 配置存储允许为 nil（磁盘回退按默认配置），不作为校验失败条件。
func TestRegisterLastResultHandlersValidation(t *testing.T) {
	ctrl := NewTaskController(nil, nil, nil, nil)
	if err := RegisterLastResultHandlers(nil, ctrl, nil, nil); err == nil {
		t.Fatal("nil 注册表应报错")
	}
	if err := RegisterLastResultHandlers(NewRegistry(), nil, nil, nil); err == nil {
		t.Fatal("nil 控制器应报错")
	}
	reg := NewRegistry()
	if err := RegisterLastResultHandlers(reg, ctrl, nil, nil); err != nil {
		t.Fatalf("首次注册失败: %v", err)
	}
	if err := RegisterLastResultHandlers(reg, ctrl, nil, nil); err == nil {
		t.Fatal("重复注册应报错")
	}
}

// TestLastResultNilStoreAvailableFalse 验证零值控制器的 nil 结果存储回 available=false。
func TestLastResultNilStoreAvailableFalse(t *testing.T) {
	removeResultBase(t, config.Default().Output.Export.File)
	payload := buildLastResultPayload(nil, nil, resultModeOfficial, nil)
	if payload.Available || payload.CSV != nil || payload.ScanCSV != nil || payload.TestCSV != nil {
		t.Fatalf("nil 存储应返回空负载: %+v", payload)
	}
}
