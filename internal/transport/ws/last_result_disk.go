package ws

import (
	"bytes"
	"encoding/csv"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/PoemMisty/CFData-WEB/internal/config"
	"github.com/PoemMisty/CFData-WEB/internal/model"
	"github.com/PoemMisty/CFData-WEB/internal/runtimepath"
	"github.com/PoemMisty/CFData-WEB/internal/speed"
)

// 磁盘回退相关常量。
const (
	// lastResultDiskMaxBytes 是单个结果 CSV 的读取上限（64 MiB）。
	//
	// 结果文件由本进程按全部命中行写出，正常远小于该上限。回退只接受普通文件
	// （目录/FIFO/设备等特殊文件直接拒绝，避免 Open FIFO 阻塞或读取 /dev/zero 无界
	// 消耗内存）；普通文件按该上限 +1 字节有界读取，超过上限视为不可用。
	lastResultDiskMaxBytes = 64 << 20
	// diskOfficialScanMessage 是官方扫描结果从磁盘恢复时的用户提示。
	diskOfficialScanMessage = "已从磁盘读取官方扫描结果"
	// diskOfficialTestMessage 是官方详细测试结果从磁盘恢复时的用户提示。
	diskOfficialTestMessage = "已从磁盘读取官方详细测试结果"
	// diskNSBMessage 是非标结果从磁盘恢复时的用户提示。
	diskNSBMessage = "已从磁盘读取非标结果"
)

// diskResultCSV 是从磁盘读取并通过基础校验的结果 CSV 内容。
//
// 字段均为本次读取的局部副本，不与 resultStore 或包级状态共享；调用方可以自由
// 修改/下发。file 是落盘展示名（相对配置时为 basename，绝对配置时为完整路径），
// 与 resultCSVFilename 的返回值一致。
type diskResultCSV struct {
	// headers 是文件原始表头（已去除 BOM）。
	headers []string
	// rows 是文件数据行（不含表头）。
	rows [][]string
	// file 是对外展示的文件名。
	file string
}

// buildLastResultPayload 组装 result/last 下行负载，内存优先、磁盘回退。
//
// 规则：
//   - store 非 nil 且该模式内存有结果时，只返回内存快照（不与磁盘合并，也不回填
//     内存缺失的那一半，例如官方内存仅有 scan 时不读取磁盘旧 test）；
//   - 内存结果为空（官方 scans+tests 均空、非标 results 空）或 store 为 nil 时，
//     按配置 output.export.file 的落盘命名读取磁盘 CSV（官方 scan/test，非标 nsb）；
//   - cfgStore 为 nil（防御/测试）时使用 config.Default()；
//   - 磁盘无文件、仅表头、坏 CSV、表头不匹配或无有效数据行时 available=false 且
//     省略所有 CSV；读取错误只经 logf 脱敏记录，不下发 system/error。
func buildLastResultPayload(
	store *resultStore,
	cfgStore *config.Store,
	mode string,
	logf func(string, ...any),
) lastResultPayload {
	// 内存有结果时优先使用内存，且绝不读取磁盘，避免把旧结果混入当前结果。
	if store != nil {
		payload := memoryLastResultPayload(store, mode)
		if payload.Available {
			return payload
		}
	}
	// 内存为空（或 store 为 nil）：按当前配置从磁盘回退。
	cfg := config.Default()
	if cfgStore != nil {
		cfg = cfgStore.Get()
	}
	payload := lastResultPayload{Mode: mode}
	switch mode {
	case resultModeOfficial:
		return buildOfficialDiskPayload(payload, cfg, logf)
	case resultModeNSB:
		return buildNSBDiskPayload(payload, cfg, logf)
	default:
		return payload
	}
}

// memoryLastResultPayload 从 resultStore 内存快照组装指定模式的负载。
//
// store 为 nil 时返回 available=false 的空负载。官方 available 以扫描+测试条数
// 判断，非标以结果条数判断；无结果时清空所有 CSV，保证 “available=false 省略 CSV”
// 的协议语义。
func memoryLastResultPayload(store *resultStore, mode string) lastResultPayload {
	payload := lastResultPayload{Mode: mode}
	if store == nil {
		return payload
	}
	switch mode {
	case resultModeOfficial:
		snap := store.snapshotOfficial()
		payload.Available = len(snap.scans) > 0 || len(snap.tests) > 0
		payload.ScanMode = snap.scanMode
		payload.TestMode = snap.testMode
		payload.Scans = toScanResultDTOs(snap.scans)
		payload.Tests = toTestResultDTOs(snap.tests)
		// 官方两套原始 CSV 独立填充；单套 csv 不再作为官方主数据源。
		payload.ScanCSV = toCSVCompletePayload(snap.scanArtifact)
		payload.TestCSV = toCSVCompletePayload(snap.testArtifact)
	case resultModeNSB:
		snap := store.snapshotNSB()
		payload.Available = len(snap.results) > 0
		payload.ScanMode = snap.scanMode
		payload.NSB = toNSBScanMessages(snap.results)
		payload.CSV = toCSVCompletePayload(snap.artifact)
	}
	// 零命中扫描只写出仅表头 CSV，但内存结果为空；此时不得下发 CSV。
	if !payload.Available {
		payload.CSV = nil
		payload.ScanCSV = nil
		payload.TestCSV = nil
	}
	return payload
}

// buildOfficialDiskPayload 尝试从磁盘恢复官方扫描与详细测试结果。
//
// 两个文件相互独立：各自读取/解析成功且有数据行时才填充对应字段与 CSV；任一成功
// 即 available=true。仅表头、坏文件或表头不匹配的文件被忽略。
func buildOfficialDiskPayload(
	payload lastResultPayload,
	cfg config.File,
	logf func(string, ...any),
) lastResultPayload {
	scanFile := resultCSVFilename(cfg.Output.Export.File, resultFileSuffixScan)
	if data, ok := readResultCSV(scanFile, logf); ok {
		if scans, ok := parseOfficialScanRows(data); ok {
			payload.Scans = toScanResultDTOs(scans)
			payload.ScanCSV = diskCSVPayload(data, diskOfficialScanMessage, 0)
			payload.Available = true
		}
	}
	testFile := resultCSVFilename(cfg.Output.Export.File, resultFileSuffixTest)
	if data, ok := readResultCSV(testFile, logf); ok {
		if tests, ok := parseOfficialTestRows(data); ok {
			payload.Tests = toTestResultDTOs(tests)
			qualified := countOfficialQualified(tests, cfg.Official.Speed.MinMB)
			payload.TestCSV = diskCSVPayload(data, diskOfficialTestMessage, qualified)
			payload.Available = true
		}
	}
	return payload
}

// buildNSBDiskPayload 尝试从磁盘恢复非标结果。
//
// 仅当文件存在、表头含 IP/端口关键列且至少解析出一行有效结果时填充 nsb 与 csv；
// scanMode 取首个可识别的 HTTPing/TCPing “扫描方式”标签，无法识别时为空。
func buildNSBDiskPayload(
	payload lastResultPayload,
	cfg config.File,
	logf func(string, ...any),
) lastResultPayload {
	file := resultCSVFilename(cfg.Output.Export.File, resultFileSuffixNSB)
	data, ok := readResultCSV(file, logf)
	if !ok {
		return payload
	}
	results, scanMode, ok := parseNSBDiskRows(data, cfg.NSB.Speed.MinMB)
	if !ok {
		return payload
	}
	payload.Available = true
	payload.ScanMode = scanMode
	payload.NSB = toNSBScanMessages(results)
	payload.CSV = diskCSVPayload(data, diskNSBMessage, countNSBQualified(results))
	return payload
}

// readResultCSV 读取并做基础校验的结果 CSV。
//
// 路径先经 runtimepath.Resolve 解析（绝对路径保留、相对路径落到运行基准目录）。
// 安全边界与包内其它文件读取一致：
//   - 先 Stat 只接受普通文件（Mode().IsRegular()），拒绝目录/FIFO/字符设备等特殊
//     文件——否则对 FIFO 的阻塞式 Open 会永久挂起 WS readLoop，/dev/zero 则会被
//     无界读取；
//   - Unix 以 O_NONBLOCK 打开（见 openRegularReadonlyFile），使 FIFO/设备的 Open 立即返回，
//     避免 Stat→Open 之间路径被替换为 FIFO 时阻塞；Open 后再 fstat 复核普通文件，
//     缩小并兜底该窗口（可拦截目录/设备等 Open 会成功的替换，FIFO 由前置普通文件
//     校验与 Unix O_NONBLOCK 兜底）；
//   - 按 lastResultDiskMaxBytes+1 字节有界读取，多读的 1 字节用于判定超限，避免
//     超大文件/设备导致 OOM。
//
// 文件不存在或超过上限时返回 ok=false 且不报错；其它读取/解析错误只经 logf 脱敏
// 记录（仅文件 basename，不泄露完整路径）后返回 ok=false。返回值是本次读取的独立
// 副本，可安全并发调用。
func readResultCSV(file string, logf func(string, ...any)) (diskResultCSV, bool) {
	if strings.TrimSpace(file) == "" {
		return diskResultCSV{}, false
	}
	path := runtimepath.Resolve(file)
	info, err := os.Stat(path)
	if err != nil {
		if !os.IsNotExist(err) {
			logDiskReadFailure(logf, path, err)
		}
		return diskResultCSV{}, false
	}
	if !info.Mode().IsRegular() || info.Size() > lastResultDiskMaxBytes {
		return diskResultCSV{}, false
	}
	fileHandle, err := openRegularReadonlyFile(path)
	if err != nil {
		logDiskReadFailure(logf, path, err)
		return diskResultCSV{}, false
	}
	defer func() { _ = fileHandle.Close() }()
	opened, err := fileHandle.Stat()
	if err != nil {
		logDiskReadFailure(logf, path, err)
		return diskResultCSV{}, false
	}
	// Open 后复核，缩小 Stat→Open 窗口（可拦截目录/设备等 Open 可成功的替换；FIFO
	// 由前置普通文件校验与 Unix O_NONBLOCK 兜底）。
	if !opened.Mode().IsRegular() {
		return diskResultCSV{}, false
	}
	raw, err := io.ReadAll(io.LimitReader(fileHandle, lastResultDiskMaxBytes+1))
	if err != nil {
		logDiskReadFailure(logf, path, err)
		return diskResultCSV{}, false
	}
	if len(raw) > lastResultDiskMaxBytes {
		return diskResultCSV{}, false
	}
	// 结果 CSV 带 UTF-8 BOM；先剥离再交给 encoding/csv，避免首列表头被污染。
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	reader := csv.NewReader(bytes.NewReader(raw))
	// 关掉默认的等宽校验，按行校验列数并跳过坏行（不同结果文件列数不同）。
	reader.FieldsPerRecord = -1
	records, err := reader.ReadAll()
	if err != nil {
		logDiskReadFailure(logf, path, err)
		return diskResultCSV{}, false
	}
	if len(records) == 0 || len(records[0]) == 0 {
		return diskResultCSV{}, false
	}
	rows := make([][]string, len(records)-1)
	copy(rows, records[1:])
	return diskResultCSV{headers: records[0], rows: rows, file: file}, true
}

// logDiskReadFailure 经注入日志回调记录磁盘读取失败，不泄露完整路径。
//
// 日志只包含 basename 与路径错误的底层原因（*os.PathError.Err），不输出
// PathError.Path；其它错误保留脱敏后的错误文本（如 CSV 解析错误只含行号）。
func logDiskReadFailure(logf func(string, ...any), path string, err error) {
	if logf == nil {
		return
	}
	detail := err.Error()
	var pathErr *os.PathError
	if errors.As(err, &pathErr) && pathErr.Err != nil {
		detail = pathErr.Err.Error()
	}
	logf("WS 上次结果磁盘读取失败 file=%s: %s", filepath.Base(path), sanitizeLogField(detail))
}

// parseOfficialScanRows 校验表头并把官方扫描数据行反解析为 model.ScanResult。
//
// 表头必须与 officialScanHeader 完全一致；列数不符、IP 为空或端口非法的行跳过。
// 返回 ok=false 表示表头不匹配或无任何有效数据行。
func parseOfficialScanRows(data diskResultCSV) ([]model.ScanResult, bool) {
	if !sameHeaders(data.headers, officialScanHeader()) {
		return nil, false
	}
	columns := len(officialScanHeader())
	results := make([]model.ScanResult, 0, len(data.rows))
	for _, row := range data.rows {
		if len(row) != columns {
			continue
		}
		ip := strings.TrimSpace(row[0])
		port, ok := parseResultPort(row[1])
		if ip == "" || !ok {
			continue
		}
		results = append(results, model.ScanResult{
			IP:         ip,
			Port:       port,
			LatencyStr: row[2],
			DataCenter: row[3],
			DCCountry:  row[4],
			Region:     row[5],
			City:       row[6],
		})
	}
	return results, len(results) > 0
}

// parseOfficialTestRows 校验表头并把官方详细测试数据行反解析为 model.TestResult。
//
// 表头必须与 officialTestHeader 完全一致；列数不符、IP 为空或端口非法的行跳过。
// 丢包率从 "25%" 还原为 0..1，延迟从 "<n>ms" 还原为时长，速度文本原样保留。
func parseOfficialTestRows(data diskResultCSV) ([]model.TestResult, bool) {
	if !sameHeaders(data.headers, officialTestHeader()) {
		return nil, false
	}
	columns := len(officialTestHeader())
	results := make([]model.TestResult, 0, len(data.rows))
	for _, row := range data.rows {
		if len(row) != columns {
			continue
		}
		ip := strings.TrimSpace(row[0])
		port, ok := parseResultPort(row[1])
		if ip == "" || !ok {
			continue
		}
		results = append(results, model.TestResult{
			IP:         ip,
			Port:       port,
			LossRate:   parsePercentRate(row[2]),
			MinLatency: parseMSDuration(row[3]),
			MaxLatency: parseMSDuration(row[4]),
			AvgLatency: parseMSDuration(row[5]),
			Speed:      row[6],
			DataCenter: row[7],
			DCCountry:  row[8],
			Region:     row[9],
			City:       row[10],
		})
	}
	return results, len(results) > 0
}

// parseNSBDiskRows 按表头名映射列位置，把非标数据行反解析为 model.IPTestResult。
//
// 兼容 compact(16 列) 与 full(25 列)：只要求表头含 “IP地址”“端口号” 关键列，
// 其余列按名称查找，避免依赖列序或误读不同版本文件。列数不足、缺 IP 或端口非法的
// 行跳过。scanMode 取首个可识别的 HTTPing/TCPing “扫描方式”标签（并非严格取首条
// 有效行：首行标签无法识别时会继续尝试后续有效行），无法识别时为空。
// 返回 ok=false 表示缺少关键列或无任何有效数据行。
func parseNSBDiskRows(data diskResultCSV, minMB float64) ([]model.IPTestResult, string, bool) {
	index := headerIndex(data.headers)
	ipCol, ok := index["IP地址"]
	if !ok {
		return nil, "", false
	}
	portCol, ok := index["端口号"]
	if !ok {
		return nil, "", false
	}
	results := make([]model.IPTestResult, 0, len(data.rows))
	scanMode := ""
	for _, row := range data.rows {
		ip := strings.TrimSpace(fieldAt(row, ipCol))
		port, ok := parseResultPort(fieldAt(row, portCol))
		if ip == "" || !ok {
			continue
		}
		result := nsbResultFromRow(row, index, minMB)
		result.IP = ip
		result.Port = port
		if scanMode == "" {
			scanMode = nsbScanModeFromLabel(nameField(row, index, "扫描方式"))
		}
		results = append(results, result)
	}
	return results, scanMode, len(results) > 0
}

// nsbResultFromRow 把单行非标数据按列名映射为 model.IPTestResult。
//
// TLS 列 true 表示 https，false 表示 http；full 格式若带“访问协议”列则以其为准。
// “-” 统一视为空（尤其 ASN 与可选字段）。速度 “-”/“未测速”/空 视为未测速
// （SpeedTested=false、SpeedText 空）；含 “MB/s” 的文本原样写入 SpeedText 并
// 重新计算 SpeedQualified（minMB<=0 按 0.1 处理，与前端/导出一致）。
func nsbResultFromRow(row []string, index map[string]int, minMB float64) model.IPTestResult {
	tlsEnabled := strings.EqualFold(strings.TrimSpace(nameField(row, index, "TLS")), "true")
	visitScheme := dashToEmpty(nameField(row, index, "访问协议"))
	if visitScheme == "" {
		if tlsEnabled {
			visitScheme = "https"
		} else {
			visitScheme = "http"
		}
	}
	speedText := strings.TrimSpace(nameField(row, index, "下载速度"))
	tested := strings.Contains(speedText, "MB/s")
	result := model.IPTestResult{
		LossRate:      parsePercentRate(nameField(row, index, "丢包率")),
		Latency:       dashToEmpty(nameField(row, index, "网络延迟")),
		OutboundIP:    dashToEmpty(nameField(row, index, "出站IP")),
		IPType:        dashToEmpty(nameField(row, index, "IP类型")),
		OriginalInput: dashToEmpty(nameField(row, index, "原始输入")),
		DataCenter:    dashToEmpty(nameField(row, index, "数据中心")),
		LocCode:       dashToEmpty(nameField(row, index, "源IP位置")),
		Region:        dashToEmpty(nameField(row, index, "地区")),
		City:          dashToEmpty(nameField(row, index, "城市")),
		ASNNumber:     dashToEmpty(nameField(row, index, "ASN号码")),
		ASNOrg:        dashToEmpty(nameField(row, index, "ASN组织")),
		VisitScheme:   visitScheme,
		TLSVersion:    dashToEmpty(nameField(row, index, "TLS版本")),
		SNI:           dashToEmpty(nameField(row, index, "SNI")),
		HTTPVersion:   dashToEmpty(nameField(row, index, "HTTP版本")),
		Warp:          dashToEmpty(nameField(row, index, "WARP")),
		Gateway:       dashToEmpty(nameField(row, index, "Gateway")),
		RBI:           dashToEmpty(nameField(row, index, "RBI")),
		Kex:           dashToEmpty(nameField(row, index, "密钥交换")),
		Timestamp:     dashToEmpty(nameField(row, index, "时间戳")),
		SpeedText:     speedText,
		SpeedTested:   tested,
	}
	if tested {
		result.DownloadSpeed, _ = parseOfficialSpeed(speedText)
		// minMB<=0 与前端/导出语义一致按 0.1 处理。
		limit := minMB
		if limit <= 0 {
			limit = 0.1
		}
		result.SpeedQualified = speed.SpeedStatus(speedText, limit) == "qualified"
	} else {
		// 未测速（含 "-"/"未测速"/空）不保留下发速度文本。
		result.SpeedText = ""
	}
	return result
}

// diskCSVPayload 用磁盘原始 headers/rows 构造下行 CSV 负载。
func diskCSVPayload(data diskResultCSV, message string, qualified int) *model.CSVCompletePayload {
	return &model.CSVCompletePayload{
		Headers:        data.headers,
		Rows:           data.rows,
		File:           data.file,
		Status:         "success",
		Message:        message,
		QualifiedCount: qualified,
	}
}

// headerIndex 建立“表头名→列下标”映射；重复列名以首次出现为准。
func headerIndex(headers []string) map[string]int {
	index := make(map[string]int, len(headers))
	for i, header := range headers {
		name := strings.TrimSpace(header)
		if _, exists := index[name]; !exists {
			index[name] = i
		}
	}
	return index
}

// fieldAt 安全读取一行中指定列；下标越界返回空串（兼容列数不足的旧文件）。
func fieldAt(row []string, col int) string {
	if col < 0 || col >= len(row) {
		return ""
	}
	return row[col]
}

// nameField 按列名安全读取一行；列不存在或越界时返回空串。
//
// 注意：map 对缺失键返回零值 0，直接 index[name]+fieldAt 会误读首列，故必须
// 先用 ok 判断列名是否存在。
func nameField(row []string, index map[string]int, name string) string {
	col, ok := index[name]
	if !ok {
		return ""
	}
	return fieldAt(row, col)
}

// sameHeaders 比较表头；逐列去除首尾空白后做全等比较。
func sameHeaders(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range want {
		if strings.TrimSpace(got[i]) != want[i] {
			return false
		}
	}
	return true
}

// parseResultPort 解析结果端口；越界或非法返回 ok=false。
func parseResultPort(text string) (int, bool) {
	port, err := strconv.Atoi(strings.TrimSpace(text))
	if err != nil || port <= 0 || port > 65535 {
		return 0, false
	}
	return port, true
}

// parsePercentRate 把 "25%" 解析为 0..1 的丢包率；非法/空返回 0，并夹取到 [0,1]。
func parsePercentRate(text string) float64 {
	value := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(text), "%"))
	rate, err := strconv.ParseFloat(value, 64)
	if err != nil {
		return 0
	}
	rate /= 100
	if rate < 0 {
		return 0
	}
	if rate > 1 {
		return 1
	}
	return rate
}

// parseMSDuration 把 "<n>ms" 解析为时长；空/非法返回 0。
func parseMSDuration(text string) time.Duration {
	value := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(text), "ms"))
	if value == "" {
		return 0
	}
	ms, err := strconv.ParseFloat(value, 64)
	if err != nil {
		return 0
	}
	return time.Duration(ms * float64(time.Millisecond))
}

// dashToEmpty 把导出用的 “-” 占位还原为空串；其余文本原样返回。
func dashToEmpty(value string) string {
	value = strings.TrimSpace(value)
	if value == "-" {
		return ""
	}
	return value
}

// nsbScanModeFromLabel 把导出标签还原为扫描方式常量；无法识别返回空串。
func nsbScanModeFromLabel(label string) string {
	switch strings.TrimSpace(label) {
	case "HTTPing":
		return model.ScanModeHTTPing
	case "TCPing":
		return model.ScanModeTCPing
	default:
		return ""
	}
}
