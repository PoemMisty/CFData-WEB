package ws

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/export"
	"github.com/PoemMisty/CFData-WEB/internal/model"
	"github.com/PoemMisty/CFData-WEB/internal/scan"
	"github.com/PoemMisty/CFData-WEB/internal/speed"
)

// resultStore 使用的最近结果来源标识。
const (
	// resultModeOfficial 表示最近落盘来自官方扫描/测试/测速。
	resultModeOfficial = "official"
	// resultModeNSB 表示最近落盘来自非标扫描/测速。
	resultModeNSB = "nsb"
	// resultFileSuffixNSB 是非标落盘文件名后缀（<file>-nsb.csv）。
	resultFileSuffixNSB = "nsb"
	// resultFileSuffixScan 是官方扫描落盘文件名后缀（<file>-scan.csv）。
	resultFileSuffixScan = "scan"
	// resultFileSuffixTest 是官方详细测试/测速落盘文件名后缀（<file>-test.csv）。
	resultFileSuffixTest = "test"
)

// officialScanHeader 返回官方扫描 CSV 的固定表头（原始结果，不受 output.export 影响）。
//
// 每次返回新切片，避免调用方修改污染共享状态（本包不持有可变的包级切片）。
func officialScanHeader() []string {
	return []string{"IP地址", "端口号", "网络延迟", "数据中心", "落地区域", "地区", "城市"}
}

// officialTestHeader 返回官方详细测试 CSV 的固定表头。
//
// 每次返回新切片，避免调用方修改污染共享状态。
func officialTestHeader() []string {
	return []string{"IP地址", "端口号", "丢包率", "最小延迟", "最大延迟", "平均延迟", "下载速度", "数据中心", "落地区域", "地区", "城市"}
}

// 结果 CSV 统一写盘文案（面向用户，不含路径或原始错误）。
const (
	// resultCSVWriteFailedMessage 是写文件失败的固定提示。
	resultCSVWriteFailedMessage = "结果 CSV 写入失败"
	// officialScanSavedMessage 是官方扫描完成并落盘后的提示。
	officialScanSavedMessage = "官方扫描完成，结果已保存"
	// officialTestSavedMessage 是官方详细测试完成并落盘后的提示。
	officialTestSavedMessage = "官方详细测试完成，结果已保存"
	// officialSpeedUpdatedMessage 是官方独立测速完成并重写 CSV 后的提示。
	officialSpeedUpdatedMessage = "官方测速完成，结果已更新"
	// nsbScanSavedMessage 是非标扫描完成并落盘后的提示。
	nsbScanSavedMessage = "非标扫描完成，结果已保存"
	// nsbSpeedSuccessMessage 是非标测速达到要求后的提示。
	nsbSpeedSuccessMessage = "测试完成"
	// nsbSpeedPartialMessage 是非标测速部分达标的提示。
	nsbSpeedPartialMessage = "测试完成，未能完成任务需求结果"
	// nsbSpeedFailedMessage 是非标测速无合格结果的提示。
	nsbSpeedFailedMessage = "未找到符合要求的结果"
)

// resultArtifact 是一次 CSV 落盘结果的快照。
//
// 字段既用于 WS 下发（headers/rows/status/message/qualifiedCount），也用于
// 远端上传读取最近 CSV（path 为 export.WriteFile 返回的 basename）。path 为空
// 表示落盘失败；此时 store 保留上一份成功 artifact 供上传。
type resultArtifact struct {
	// path 是最近成功写入的文件名（save 后为 basename）。
	path string
	// headers 是 CSV 表头。
	headers []string
	// rows 是 CSV 数据行（不含表头）。
	rows [][]string
	// status 是面向用户的状态：success/partial/failed。
	status string
	// message 是面向用户的提示文案。
	message string
	// qualifiedCount 是合格结果数量。
	qualifiedCount int
}

// resultStore 是 ws 实例级“最近结果 CSV”状态。
//
// 并发约束：所有字段由 mu 保护，禁止在持锁期间执行广播或网络/磁盘 IO 之外的
// 长阻塞操作；写盘在锁外完成，成功后才用锁内替换 artifact，避免读方看到半成品。
// 无包级可变状态；每个 TaskController 各持有一个实例。
//
// 不变量：写方由 task.Manager 的全局单任务串行化——同一时刻至多一个扫描/测速任务
// 在写本 store，因此“锁内快照 → 锁外渲染落盘 → 锁内替换 artifact/latestMode”可
// 视为单一原子步骤；当前**不支持并发写**，若未来引入并行写方，必须重新设计读写
// 次序（例如代际号 + 条件替换）以避免后完成者覆盖新结果。
type resultStore struct {
	// mu 保护下列全部可变状态。
	mu sync.Mutex
	// logf 是服务端内部日志回调，写盘失败时经此脱敏记录；可为 nil。
	logf func(string, ...any)
	// writeFile 是落盘 seam，默认 export.WriteFile；测试可替换以模拟写失败。
	writeFile func(path, format, content string) (string, error)
	// officialScans 是最近一次成功官方扫描结果。
	officialScans []model.ScanResult
	// officialTests 是最近一次成功官方详细测试结果（新扫描会清空）。
	officialTests []model.TestResult
	// officialScanMode 是最近官方扫描使用的扫描方式（不含详细测试覆盖）。
	officialScanMode string
	// officialTestMode 是最近官方详细测试使用的扫描方式；空表示无详细测试。
	officialTestMode string
	// officialScanArtifact 是最近一次成功写盘的官方扫描 CSV（<file>-scan.csv）。
	officialScanArtifact resultArtifact
	// officialTestArtifact 是最近一次成功写盘的官方详细测试 CSV（<file>-test.csv）。
	officialTestArtifact resultArtifact
	// nsbResults 是最近一次成功非标扫描结果。
	nsbResults []model.IPTestResult
	// nsbScanMode 是最近非标扫描使用的扫描方式。
	nsbScanMode string
	// nsbArtifact 是最近一次成功写盘的非标 CSV。
	nsbArtifact resultArtifact
	// latestMode 标记最近一次成功写盘来源（official/nsb）；空表示尚未落盘。
	latestMode string
}

// newResultStore 创建最近结果存储。
//
// 参数：
//   - logf：服务端内部日志回调（格式同 fmt.Printf），可为 nil；只用于写盘失败
//     等内部细节，不向客户端下发。
func newResultStore(logf func(string, ...any)) *resultStore {
	return &resultStore{logf: logf, writeFile: export.WriteFile}
}

// setOfficialScan 保存官方扫描结果并重写官方扫描 CSV（<file>-scan.csv）。
//
// 新扫描会清空上一轮详细测试的内存结果、测试扫描方式与测试 artifact 引用，避免
// 后续独立测速把旧测试结果合并进新扫描，也避免“上次结果/上传”继续使用陈旧测试。
// 已落盘的 <file>-test.csv 文件本身不删除（历史文件保留）。即使本次扫描写盘失败也
// **不回滚**旧的 test artifact 引用——旧测试已因新扫描失效，回滚会让 latestArtifact
// 重新指向过期测试。返回本次写盘 artifact（失败时 path 为空、status=failed）；
// 成功时同时更新 latestMode。调用方负责在任务体内广播返回的 artifact。
func (s *resultStore) setOfficialScan(scans []model.ScanResult, scanMode string, cfg config.File) resultArtifact {
	s.mu.Lock()
	s.officialScans = append([]model.ScanResult(nil), scans...)
	s.officialTests = nil
	s.officialScanMode = scanMode
	s.officialTestMode = ""
	// 新扫描使上一轮详细测试失效：仅清除内存 artifact 引用，不删除磁盘文件。
	s.officialTestArtifact = resultArtifact{}
	s.mu.Unlock()
	return s.writeOfficialScan(cfg)
}

// setOfficialTests 保存官方详细测试结果并重写官方详细测试 CSV（<file>-test.csv）。
//
// 详细测试成功后以测试结果重写测试 CSV（对齐前端 officialTest 来源）。scanMode
// 是该次详细测试实际生效的扫描方式，独立于官方扫描方式（两者可不同）。返回本次
// 写盘 artifact；扫描结果仍保留，用于后续合并测速。
func (s *resultStore) setOfficialTests(tests []model.TestResult, scanMode string, cfg config.File) resultArtifact {
	s.mu.Lock()
	s.officialTests = append([]model.TestResult(nil), tests...)
	s.officialTestMode = scanMode
	s.mu.Unlock()
	return s.writeOfficialTest(cfg, officialTestSavedMessage)
}

// clearOfficialTests 清空官方详细测试的内存结果与扫描方式，但保留其 artifact。
//
// 用于详细测试零结果的边界：避免后续官方测速合并上一轮陈旧测试并重写 CSV；同时
// **保留上一份成功 test artifact**（不删除已落盘文件），使“上次结果/上传”仍可读取
// 上一次成功测试。并发约束与其它写方法一致，调用方需处于全局单任务写路径。
func (s *resultStore) clearOfficialTests() {
	s.mu.Lock()
	s.officialTests = nil
	s.officialTestMode = ""
	s.mu.Unlock()
}

// mergeOfficialSpeed 把测速结果合并进官方详细测试并重写测试 CSV（<file>-test.csv）。
//
// 合并规则对齐前端 mergeTestAndSpeed：先按 ip:port 命中，再回退同 IP，last-wins；
// 仅已测项参与合并。没有详细测试结果时返回 (零值,false)，由调用方保持 CSV 不变且
// 不广播。写盘失败时仍保留合并后的内存测试结果，仅 artifact 保持上一份成功值。
func (s *resultStore) mergeOfficialSpeed(measurements []speed.Measurement, cfg config.File) (resultArtifact, bool) {
	s.mu.Lock()
	if len(s.officialTests) == 0 {
		s.mu.Unlock()
		return resultArtifact{}, false
	}
	s.officialTests = mergeOfficialMeasurements(s.officialTests, measurements)
	s.mu.Unlock()
	return s.writeOfficialTest(cfg, officialSpeedUpdatedMessage), true
}

// setNSBResults 保存非标扫描结果并重写非标 CSV。
//
// CSV 列沿用 legacy NSB 16/25 列规则（由 scan.NSBCSVHeaders/NSBCSVRow 决定），
// 不套用 output.export 筛选。返回本次写盘 artifact。
func (s *resultStore) setNSBResults(results []model.IPTestResult, scanMode string, cfg config.File) resultArtifact {
	s.mu.Lock()
	s.nsbResults = append([]model.IPTestResult(nil), results...)
	s.nsbScanMode = scanMode
	s.mu.Unlock()
	return s.writeNSB(cfg, false)
}

// mergeNSBSpeed 把测速结果合并进非标结果并重写 CSV。
//
// 合并规则对齐前端 mergeNSBSpeed：先按 ip:port 命中，再回退同 IP，last-wins；
// 未测速/取消项跳过。更新 SpeedText/DownloadSpeed/SpeedTested/SpeedQualified，
// 其中合格标记按 m.Text 与 nsb.speed.minMB（<=0 按 0.1）重算，覆盖单点测速
// Measurement.Qualified 恒为 false 的语义。状态按合格数决定：无合格=failed、
// 少于 limit=partial、其余 success。
//
// 与官方 mergeOfficialSpeed 对称：只要无内存结果就返回 (零值,false)，调用方跳过
// 写盘/广播。合并只能更新既有行、无法追加测速目标，若放任写盘会把磁盘已有 CSV
// 覆盖成仅表头（后端重启后前端仍持有目标直接 NSB 测速即可触发）。合并后仍为空也
// 跳过（防御性）。
func (s *resultStore) mergeNSBSpeed(measurements []speed.Measurement, cfg config.File) (resultArtifact, bool) {
	s.mu.Lock()
	if len(s.nsbResults) == 0 {
		s.mu.Unlock()
		return resultArtifact{}, false
	}
	s.nsbResults = mergeNSBMeasurements(s.nsbResults, measurements, cfg.NSB.Speed.MinMB)
	if len(s.nsbResults) == 0 {
		s.mu.Unlock()
		return resultArtifact{}, false
	}
	s.mu.Unlock()
	return s.writeNSB(cfg, true), true
}

// latestArtifact 返回最近一次成功落盘 artifact 的副本。
//
// 第二个返回值为 false 表示尚未成功落盘。用于远端上传读取最近 CSV；失败写盘
// 不会覆盖这里，故调用方拿到的一定是上一次成功文件。
func (s *resultStore) latestArtifact() (resultArtifact, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch s.latestMode {
	case resultModeOfficial:
		// 官方优先返回详细测试 artifact，其次扫描 artifact；两者独立保存、互不覆盖。
		if s.officialTestArtifact.path != "" {
			return cloneArtifact(s.officialTestArtifact), true
		}
		if s.officialScanArtifact.path != "" {
			return cloneArtifact(s.officialScanArtifact), true
		}
		return resultArtifact{}, false
	case resultModeNSB:
		if s.nsbArtifact.path == "" {
			return resultArtifact{}, false
		}
		return cloneArtifact(s.nsbArtifact), true
	default:
		return resultArtifact{}, false
	}
}

// officialResultSnapshot 是官方最近结果的锁内副本。
//
// 切片与 artifact 的 headers/rows 均已在锁内深拷贝，调用方修改不会被 resultStore
// 观察到。artifact.path 为空表示尚未成功落盘（或仅写盘失败）。
type officialResultSnapshot struct {
	// scans 是最近一次官方扫描结果副本。
	scans []model.ScanResult
	// tests 是最近一次官方详细测试结果副本。
	tests []model.TestResult
	// scanMode 是最近官方扫描方式。
	scanMode string
	// testMode 是最近官方详细测试方式；空表示无详细测试。
	testMode string
	// scanArtifact 是最近一次成功落盘的官方扫描 CSV 副本。
	scanArtifact resultArtifact
	// testArtifact 是最近一次成功落盘的官方详细测试 CSV 副本。
	testArtifact resultArtifact
}

// nsbResultSnapshot 是非标最近结果的锁内副本；artifact 语义同官方。
type nsbResultSnapshot struct {
	// results 是最近一次非标扫描结果副本。
	results []model.IPTestResult
	// scanMode 是最近非标扫描方式。
	scanMode string
	// artifact 是最近一次成功落盘的非标 CSV 副本。
	artifact resultArtifact
}

// snapshotOfficial 返回官方最近结果的一份副本。
//
// 并发约束：仅在锁内复制切片与 artifact，DTO 转换/CSV 组装等开销较大的工作由
// 调用方在锁外完成，避免长期持锁阻塞写方。无官方结果时返回空切片与零值 artifact。
func (s *resultStore) snapshotOfficial() officialResultSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return officialResultSnapshot{
		scans:        append([]model.ScanResult(nil), s.officialScans...),
		tests:        append([]model.TestResult(nil), s.officialTests...),
		scanMode:     s.officialScanMode,
		testMode:     s.officialTestMode,
		scanArtifact: cloneArtifact(s.officialScanArtifact),
		testArtifact: cloneArtifact(s.officialTestArtifact),
	}
}

// snapshotNSB 返回非标最近结果的一份副本；并发约束同 snapshotOfficial。
func (s *resultStore) snapshotNSB() nsbResultSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return nsbResultSnapshot{
		results:  append([]model.IPTestResult(nil), s.nsbResults...),
		scanMode: s.nsbScanMode,
		artifact: cloneArtifact(s.nsbArtifact),
	}
}

// cloneArtifact 深拷贝 artifact，避免调用方修改 headers/rows 影响内部状态。
func cloneArtifact(a resultArtifact) resultArtifact {
	a.headers = append([]string(nil), a.headers...)
	rows := make([][]string, len(a.rows))
	for i, row := range a.rows {
		rows[i] = append([]string(nil), row...)
	}
	a.rows = rows
	return a
}

// writeOfficialScan 渲染并写入官方扫描原始 CSV（<file>-scan.csv）。
//
// 表头与行固定取自 model.ScanResult 原始字段，全部行、不排序、不筛选、不读
// output.export；空结果只写表头。渲染与落盘在锁外进行，成功后才更新 artifact 与
// latestMode；失败时保留上一份成功 artifact 供上传，只经 logf 脱敏记录。
func (s *resultStore) writeOfficialScan(cfg config.File) resultArtifact {
	s.mu.Lock()
	scans := append([]model.ScanResult(nil), s.officialScans...)
	s.mu.Unlock()

	headers := officialScanHeader()
	rows := officialScanRowsRaw(scans)
	content, err := encodeCSV(headers, rows, false)
	if err != nil {
		s.logWriteFailure(resultModeOfficial, err)
		return resultArtifact{headers: headers, rows: rows, status: "failed", message: resultCSVWriteFailedMessage}
	}
	path, err := s.writeFile(resultCSVFilename(cfg.Output.Export.File, resultFileSuffixScan), "csv", content)
	if err != nil {
		s.logWriteFailure(resultModeOfficial, err)
		return resultArtifact{headers: headers, rows: rows, status: "failed", message: resultCSVWriteFailedMessage}
	}
	artifact := resultArtifact{
		path:           path,
		headers:        headers,
		rows:           rows,
		status:         "success",
		message:        officialScanSavedMessage,
		qualifiedCount: 0,
	}
	s.mu.Lock()
	s.officialScanArtifact = cloneArtifact(artifact)
	s.latestMode = resultModeOfficial
	s.mu.Unlock()
	return cloneArtifact(artifact)
}

// writeOfficialTest 渲染并写入官方详细测试原始 CSV（<file>-test.csv）。
//
// 表头与行固定取自 model.TestResult 原始字段，全部行、不排序、不筛选、不读
// output.export；空结果只写表头。qualified 仅用于 WS 下发的合格计数，不影响内容。
func (s *resultStore) writeOfficialTest(cfg config.File, successMessage string) resultArtifact {
	s.mu.Lock()
	tests := append([]model.TestResult(nil), s.officialTests...)
	s.mu.Unlock()

	headers := officialTestHeader()
	rows := officialTestRowsRaw(tests)
	qualified := countOfficialQualified(tests, cfg.Official.Speed.MinMB)
	content, err := encodeCSV(headers, rows, false)
	if err != nil {
		s.logWriteFailure(resultModeOfficial, err)
		return resultArtifact{headers: headers, rows: rows, status: "failed", message: resultCSVWriteFailedMessage, qualifiedCount: qualified}
	}
	path, err := s.writeFile(resultCSVFilename(cfg.Output.Export.File, resultFileSuffixTest), "csv", content)
	if err != nil {
		s.logWriteFailure(resultModeOfficial, err)
		return resultArtifact{headers: headers, rows: rows, status: "failed", message: resultCSVWriteFailedMessage, qualifiedCount: qualified}
	}
	artifact := resultArtifact{
		path:           path,
		headers:        headers,
		rows:           rows,
		status:         "success",
		message:        successMessage,
		qualifiedCount: qualified,
	}
	s.mu.Lock()
	s.officialTestArtifact = cloneArtifact(artifact)
	s.latestMode = resultModeOfficial
	s.mu.Unlock()
	return cloneArtifact(artifact)
}

// officialScanRowsRaw 把官方扫描结果映射为固定 7 列原始行（缺失为空串）。
func officialScanRowsRaw(scans []model.ScanResult) [][]string {
	rows := make([][]string, 0, len(scans))
	for _, res := range scans {
		rows = append(rows, []string{
			res.IP,
			strconv.Itoa(res.Port),
			res.LatencyStr,
			res.DataCenter,
			res.DCCountry,
			res.Region,
			res.City,
		})
	}
	return rows
}

// officialTestRowsRaw 把官方详细测试结果映射为固定 11 列原始行（缺失为空串）。
//
// 丢包率按 "%.0f%%" 从 0..1 小数格式化；最小/最大/平均延迟取整数毫秒，零值视为
// 缺失并输出空串；其余文本字段原样输出。
func officialTestRowsRaw(tests []model.TestResult) [][]string {
	rows := make([][]string, 0, len(tests))
	for _, res := range tests {
		rows = append(rows, []string{
			res.IP,
			strconv.Itoa(res.Port),
			fmt.Sprintf("%.0f%%", res.LossRate*100),
			formatDurationMS(res.MinLatency),
			formatDurationMS(res.MaxLatency),
			formatDurationMS(res.AvgLatency),
			res.Speed,
			res.DataCenter,
			res.DCCountry,
			res.Region,
			res.City,
		})
	}
	return rows
}

// formatDurationMS 把时长格式化为整数毫秒文本；零值视为缺失并返回空串。
func formatDurationMS(value time.Duration) string {
	if value == 0 {
		return ""
	}
	return fmt.Sprintf("%dms", value.Milliseconds())
}

// writeNSB 渲染并写入非标 CSV。
//
// includeSpeed 仅当任一结果已测速时为 true，与前端本地导出/legacy 扫描后语义
// 一致：未跑测速时速度列输出 "-"，不因 nsb.speed.limit 默认值而显示“未测速”。
// 空结果也会写出仅表头的 CSV。speedPhase 为 true 时按测速合格数决定 status/
// message（legacy 语义），否则扫描完成统一 success。写盘失败处理同官方。
func (s *resultStore) writeNSB(cfg config.File, speedPhase bool) resultArtifact {
	s.mu.Lock()
	results := append([]model.IPTestResult(nil), s.nsbResults...)
	scanMode := s.nsbScanMode
	s.mu.Unlock()

	includeSpeed := false
	for _, r := range results {
		if r.SpeedTested {
			includeSpeed = true
			break
		}
	}
	headers := scan.NSBCSVHeaders(cfg.NSB.Compact)
	rows := make([][]string, 0, len(results))
	for _, r := range results {
		rows = append(rows, scan.NSBCSVRow(r, includeSpeed, cfg.NSB.Compact, scanMode))
	}
	// 落盘原始 CSV 不套用导出/上传的公式注入转义。
	content, err := encodeCSV(headers, rows, false)
	if err != nil {
		s.logWriteFailure(resultModeNSB, err)
		return resultArtifact{headers: headers, rows: rows, status: "failed", message: resultCSVWriteFailedMessage, qualifiedCount: countNSBQualified(results)}
	}
	path, err := s.writeFile(resultCSVFilename(cfg.Output.Export.File, resultFileSuffixNSB), "csv", content)
	if err != nil {
		s.logWriteFailure(resultModeNSB, err)
		return resultArtifact{headers: headers, rows: rows, status: "failed", message: resultCSVWriteFailedMessage, qualifiedCount: countNSBQualified(results)}
	}
	qualified := countNSBQualified(results)
	status, message := "success", nsbScanSavedMessage
	if speedPhase {
		status, message = nsbSpeedStatus(qualified, cfg.NSB.Speed.Limit)
	}
	artifact := resultArtifact{
		path:           path,
		headers:        headers,
		rows:           rows,
		status:         status,
		message:        message,
		qualifiedCount: qualified,
	}
	s.mu.Lock()
	s.nsbArtifact = cloneArtifact(artifact)
	s.latestMode = resultModeNSB
	s.mu.Unlock()
	return cloneArtifact(artifact)
}

// logWriteFailure 经注入 logf 记录写盘失败，错误文本先脱敏。
func (s *resultStore) logWriteFailure(mode string, err error) {
	if s.logf == nil {
		return
	}
	s.logf("WS 结果 CSV 写入失败 mode=%s: %s", mode, sanitizeLogField(err.Error()))
}

// exportOptionsFromConfig 由配置构造导出参数。
//
// format 决定最终格式；qualifiedSpeedMin 是合格判定阈值（官方取 official.speed.minMB）。
// 数值过滤阈值来自 output.export，与 config.Export 一一对应。
func exportOptionsFromConfig(cfg config.File, format string, qualifiedSpeedMin float64) export.Options {
	e := cfg.Output.Export
	return export.Options{
		Format:            format,
		Fields:            e.Fields,
		Custom:            e.Custom,
		IPType:            e.IPType,
		Qualified:         e.Qualified,
		V6Bracket:         e.V6Bracket,
		Separator:         e.Separator,
		StartRow:          e.StartRow,
		EndRow:            e.EndRow,
		QualifiedSpeedMin: qualifiedSpeedMin,
		LatencyMax:        e.LatencyMax,
		LossMax:           e.LossMax,
		SpeedMin:          e.SpeedMin,
	}
}

// renderLatest 从内存中的最近结果按配置重新渲染上传内容。
//
// 返回值 ok 为 false 表示内存中尚无任何最近结果，调用方应回退磁盘候选。官方来源
// 使用 output.export 的格式、字段与筛选；非标来源保持固定列格式（仅按数值阈值
// 过滤行，不改变列集），避免破坏 legacy NSB CSV 结构。返回内容不含 BOM。
//
// 并发约束：仅短暂持锁复制切片与模式，渲染在锁外完成，避免阻塞写方。
func (s *resultStore) renderLatest(cfg config.File) (string, bool) {
	s.mu.Lock()
	mode := s.latestMode
	if mode == "" {
		// 尚未成功落盘时按内存内容推断：优先官方，其次非标。
		switch {
		case len(s.officialScans) > 0 || len(s.officialTests) > 0:
			mode = resultModeOfficial
		case len(s.nsbResults) > 0:
			mode = resultModeNSB
		}
	}
	scans := append([]model.ScanResult(nil), s.officialScans...)
	tests := append([]model.TestResult(nil), s.officialTests...)
	officialScanMode := s.officialScanMode
	officialTestMode := s.officialTestMode
	nsbResults := append([]model.IPTestResult(nil), s.nsbResults...)
	nsbScanMode := s.nsbScanMode
	s.mu.Unlock()

	switch mode {
	case resultModeOfficial:
		if len(scans) == 0 && len(tests) == 0 {
			return "", false
		}
		scanMode := officialScanMode
		if len(tests) > 0 && officialTestMode != "" {
			scanMode = officialTestMode
		}
		opts := exportOptionsFromConfig(cfg, cfg.Output.Export.Format, cfg.Official.Speed.MinMB)
		if len(tests) == 0 {
			// 仅有扫描结果时，扫描行无丢包/网速列，忽略这两项过滤（与前端一致）。
			opts.LossMax = nil
			opts.SpeedMin = nil
		}
		content, err := export.Render(export.OfficialRows(scans, tests, scanMode), opts)
		if err != nil {
			return "", false
		}
		return content, true
	case resultModeNSB:
		if len(nsbResults) == 0 {
			return "", false
		}
		content, err := renderNSBContent(cfg, nsbResults, nsbScanMode)
		if err != nil {
			return "", false
		}
		return content, true
	default:
		return "", false
	}
}

// renderNSBContent 按固定列格式渲染非标结果，并应用 output.export 的数值阈值。
//
// 非标 CSV 列集由 scan.NSBCSVHeaders/NSBCSVRow 决定，不套用 output.export 的字段
// 选择；数值过滤仅作用于行（延迟/丢包/网速），保持列与 legacy 一致。返回内容不含 BOM。
func renderNSBContent(cfg config.File, results []model.IPTestResult, scanMode string) (string, error) {
	opts := exportOptionsFromConfig(cfg, "csv", cfg.NSB.Speed.MinMB)
	includeSpeed := false
	for _, r := range results {
		if r.SpeedTested {
			includeSpeed = true
			break
		}
	}
	exportRows := export.NSBRows(results, scanMode, includeSpeed)
	filtered := make([]model.IPTestResult, 0, len(results))
	for i, row := range exportRows {
		if export.MatchNumeric(row, opts) {
			filtered = append(filtered, results[i])
		}
	}
	headers := scan.NSBCSVHeaders(cfg.NSB.Compact)
	rows := make([][]string, 0, len(filtered))
	for _, r := range filtered {
		rows = append(rows, scan.NSBCSVRow(r, includeSpeed, cfg.NSB.Compact, scanMode))
	}
	// 非标上传回退属于“上传”内容，需套用公式注入转义；落盘路径不转义。
	return encodeCSV(headers, rows, true)
}

// encodeCSV 用 encoding/csv 编码表头与数据行，返回不含 BOM 的文本。
//
// sanitize 为 true 时对表头与每个单元格套用公式注入转义（仅用于上传内容）；落盘
// 原始 CSV 必须传 false，保持原值不转义。转义规则见 export 包的 sanitizeCSVCell，
// 此处复用其导出的 CSVSanitizeCell 以保持 Go/Web 口径一致。
func encodeCSV(headers []string, rows [][]string, sanitize bool) (string, error) {
	var buf bytes.Buffer
	writer := csv.NewWriter(&buf)
	if err := writer.Write(encodeCSVCells(headers, sanitize)); err != nil {
		return "", err
	}
	for _, row := range rows {
		if err := writer.Write(encodeCSVCells(row, sanitize)); err != nil {
			return "", err
		}
	}
	writer.Flush()
	return buf.String(), writer.Error()
}

// encodeCSVCells 在需要时对一行单元格做公式注入转义，返回新切片。
func encodeCSVCells(cells []string, sanitize bool) []string {
	if !sanitize {
		return cells
	}
	out := make([]string, len(cells))
	for i, cell := range cells {
		out[i] = export.CSVSanitizeCell(cell)
	}
	return out
}

// resultCSVFilename 以 output.export.file 为基名追加来源后缀并统一 .csv 扩展名。
//
// 规则：
//   - 空文件名用 cfdata 作基名，得到 cfdata-scan.csv/cfdata-test.csv/cfdata-nsb.csv；
//   - 先经 export.SafeFilename 去目录，再剥离原扩展名并追加 -<suffix>；
//   - 官方扫描用 scan、官方详细测试/测速用 test、非标用 nsb；
//   - 基名已带对应后缀时不重复追加；
//   - 最终再次经 SafeFilename 归一，防止目录穿越。
func resultCSVFilename(file, mode string) string {
	raw := strings.TrimSpace(file)
	dir := ""
	if raw != "" && filepath.IsAbs(raw) {
		dir = filepath.Dir(raw)
		raw = filepath.Base(raw)
	}
	if raw == "" {
		raw = "cfdata"
	}
	name := export.SafeFilename(raw)
	ext := filepath.Ext(name)
	base := strings.TrimSuffix(name, ext)
	if base == "" {
		base = name
	}
	suffix := "-" + mode
	if !strings.HasSuffix(base, suffix) {
		base += suffix
	}
	result := export.SafeFilename(base + ".csv")
	if dir != "" {
		return filepath.Join(dir, result)
	}
	return result
}

// mergeOfficialMeasurements 返回合并测速后的官方测试结果副本。
//
// last-wins：后出现的测速项覆盖先出现的同 ip:port / 同 IP 值；未测速项跳过。
func mergeOfficialMeasurements(tests []model.TestResult, measurements []speed.Measurement) []model.TestResult {
	byPort, byIP := indexMeasurements(measurements)
	out := append([]model.TestResult(nil), tests...)
	for i := range out {
		key := fmt.Sprintf("%s:%d", out[i].IP, out[i].Port)
		if m, ok := byPort[key]; ok {
			out[i].Speed = m.Text
			continue
		}
		if m, ok := byIP[out[i].IP]; ok {
			out[i].Speed = m.Text
		}
	}
	return out
}

// mergeNSBMeasurements 返回合并测速后的非标结果副本。
//
// last-wins：后出现的测速项覆盖先出现的同 ip:port / 同 IP 值；未测速项跳过。
// 合格标记不直接取 m.Qualified（单点 speed/start 恒为 false），而是按 m.Text 与
// minMB 重算（minMB<=0 按 0.1），对齐前端 mergeNSBSpeed；SpeedTested 仍取
// m.Tested，SpeedText/DownloadSpeed 原样写入。
func mergeNSBMeasurements(results []model.IPTestResult, measurements []speed.Measurement, minMB float64) []model.IPTestResult {
	if minMB <= 0 {
		minMB = 0.1
	}
	byPort, byIP := indexMeasurements(measurements)
	out := append([]model.IPTestResult(nil), results...)
	for i := range out {
		key := fmt.Sprintf("%s:%d", out[i].IP, out[i].Port)
		m, ok := byPort[key]
		if !ok {
			m, ok = byIP[out[i].IP]
		}
		if !ok {
			continue
		}
		out[i].SpeedText = m.Text
		out[i].DownloadSpeed = m.MBps
		out[i].SpeedTested = m.Tested
		out[i].SpeedQualified = m.Tested && speed.SpeedStatus(m.Text, minMB) == "qualified"
	}
	return out
}

// indexMeasurements 按 ip:port 与 IP 建立测速索引，未测速项跳过。
func indexMeasurements(measurements []speed.Measurement) (map[string]speed.Measurement, map[string]speed.Measurement) {
	byPort := make(map[string]speed.Measurement, len(measurements))
	byIP := make(map[string]speed.Measurement, len(measurements))
	for _, m := range measurements {
		if !m.Tested {
			continue
		}
		byPort[fmt.Sprintf("%s:%d", m.IP, m.Port)] = m
		byIP[m.IP] = m
	}
	return byPort, byIP
}

// countOfficialQualified 统计官方测试结果中达到 minMB 的数量。
//
// minMB<=0 按 0.1 处理，与前端与 export 的合格筛选一致；速度文本需含 "MB/s"
// 且可解析。官方扫描结果无 speed 字段，因此无详细测试时自然为 0。
func countOfficialQualified(tests []model.TestResult, minMB float64) int {
	if minMB <= 0 {
		minMB = 0.1
	}
	count := 0
	for _, t := range tests {
		if value, ok := parseOfficialSpeed(t.Speed); ok && value >= minMB {
			count++
		}
	}
	return count
}

// parseOfficialSpeed 解析形如 "12.34MB/s" 的官方速度文本。
func parseOfficialSpeed(text string) (float64, bool) {
	text = strings.TrimSpace(text)
	if !strings.Contains(text, "MB/s") {
		return 0, false
	}
	value, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(text, "MB/s")), 64)
	if err != nil {
		return 0, false
	}
	return value, true
}

// countNSBQualified 统计非标结果中 SpeedQualified 的数量。
func countNSBQualified(results []model.IPTestResult) int {
	count := 0
	for _, r := range results {
		if r.SpeedQualified {
			count++
		}
	}
	return count
}

// broadcastResultArtifact 依次广播通用“后端最近结果 CSV”表头与完成事件。
//
// 复用 nsb/csv_header 与 nsb/csv_complete，不新增协议消息类型；官方与非标都走
// 同一通道。表头事件只带 headers（rows 为空），完成事件带完整 headers/rows/
// file/status/message/qualifiedCount。调用方须在任务体内、stop() drain 之后且
// 返回前调用，保证事件先于 task/ended；广播本身不得持有 resultStore 锁。
func broadcastResultArtifact(ctrl *TaskController, artifact resultArtifact) {
	if ctrl == nil {
		return
	}
	ctrl.broadcast(TypeNSBCSVHeader, model.CSVHeaderPayload{
		Headers: artifact.headers,
		Rows:    [][]string{},
		File:    artifact.path,
	})
	ctrl.broadcast(TypeNSBCSVComplete, model.CSVCompletePayload{
		Headers:        artifact.headers,
		Rows:           artifact.rows,
		File:           artifact.path,
		Status:         artifact.status,
		Message:        artifact.message,
		QualifiedCount: artifact.qualifiedCount,
	})
}

// nsbSpeedStatus 按 legacy 语义把非标测速合格数映射为状态与文案。
//
// qualified==0 → failed/“未找到符合要求的结果”；qualified<limit →
// partial/“测试完成，未能完成任务需求结果”；其余 success/“测试完成”。
func nsbSpeedStatus(qualified, limit int) (string, string) {
	if qualified == 0 {
		return "failed", nsbSpeedFailedMessage
	}
	if qualified < limit {
		return "partial", nsbSpeedPartialMessage
	}
	return "success", nsbSpeedSuccessMessage
}
