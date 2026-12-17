package export

import (
	"encoding/csv"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/PoemMisty/CFData-WEB/internal/runtimepath"
)

// UTF-8 BOM 作为常量（字符串不可变，避免包级可变状态）。
const utf8BOM = "\xEF\xBB\xBF"

// defaultSpeedMin 是 qualified 筛选的默认速度阈值（MB/s）。
const defaultSpeedMin = 0.1

// Options 是导出参数，字段语义对齐 config.Export。
type Options struct {
	// Format 是导出格式：csv 或 txt；空视为 txt。非 txt 按 CSV 处理（与 legacy 一致）。
	Format string
	// Fields 是字段选择：compact/all/ipport 或逗号分隔的字段 key；空视为 compact。
	Fields string
	// Custom 是自定义字段，格式为“标题:内容”或“key=标题:内容”，多项用逗号分隔。
	Custom string
	// IPType 是 IP 类型筛选：all/ipv4/ipv6；空视为 all。
	IPType string
	// Qualified 是合格筛选：all/qualified/unqualified；空视为 all。
	Qualified string
	// V6Bracket 表示 TXT 导出时是否对 IPv6 地址加方括号。
	V6Bracket bool
	// Separator 是 TXT 额外字段分隔符；空视为 "-"，"空格"/"space"→" "，"\\t"/"tab"→"\t"。
	Separator string
	// StartRow 是起始行（从 1 起，含端点）；<1 视为 1。
	StartRow int
	// EndRow 是结束行（含端点）；<=0 或超长视为末尾；<start 时返回空。
	EndRow int
	// QualifiedSpeedMin 是 qualified 筛选阈值（MB/s）；<=0 视为 0.1。
	//
	// 注意：它与下方 SpeedMin 语义不同——此字段仅用于判定“合格/不合格”，
	// SpeedMin 是独立的网速数值过滤下限。
	QualifiedSpeedMin float64
	// LatencyMax 是延迟数值过滤上限（毫秒）；nil 或 <=0 表示关闭，
	// >0 表示只保留延迟严格小于该值的行。
	LatencyMax *int
	// LossMax 是丢包率数值过滤上限（百分比）；nil 表示关闭，
	// 0 表示只保留 0% 丢包，>0 表示只保留丢包率 <= 该值的行。
	LossMax *float64
	// SpeedMin 是网速数值过滤下限（MB/s）；nil 或 <=0 表示关闭，
	// >0 表示只保留网速严格大于该值的行。
	SpeedMin *float64
}

// Filter 依次应用 IP 类型、合格、延迟、丢包、网速与行区间筛选。
//
// 过滤顺序固定为：IP 类型 → 合格 → 延迟 → 丢包 → 网速 → 行区间（区间在最后，
// 保证“行号”针对过滤后的结果）。延迟/丢包/网速为 AND 关系；对应阈值未启用时
// 直接跳过。只要某一数值条件启用，缺失或无法解析该字段的行一律被丢弃，避免把
// 未知值误当作 0 纳入结果。
//
// 返回的是 rows 的子切片（不复制行内容）；顺序保持不变。
func Filter(rows []Row, opts Options) []Row {
	rows = filterByIPType(rows, opts.IPType)
	rows = filterByQualified(rows, opts.Qualified, opts.QualifiedSpeedMin)
	rows = filterByLatency(rows, opts.LatencyMax)
	rows = filterByLoss(rows, opts.LossMax)
	rows = filterBySpeed(rows, opts.SpeedMin)
	return sliceRange(rows, opts.StartRow, opts.EndRow)
}

// Format 应用自定义字段、解析字段选择并渲染内容；不应用 Filter。
//
// CSV 输出含中文表头并做标准 CSV 转义；TXT 每行形如 "ip:port#extra1<sep>extra2"，
// IPv6 可选方括号，额外字段仅输出非空项。返回内容不含 BOM。
//
// 自定义字段会先复制行再覆盖，避免修改调用方传入的 Row。
func Format(rows []Row, opts Options) (string, error) {
	format := normalizeFormat(opts.Format)
	custom := parseCustomFields(opts.Custom)
	fields := resolveFields(opts.Fields, format, rows, custom)
	rendered := applyCustomFields(rows, custom)
	if format == "txt" {
		return formatTXT(rendered, fields, opts), nil
	}
	return formatCSV(rendered, fields, custom)
}

// Render 等价于 Filter 后再 Format，是调用方获取最终导出/上传内容的常用入口。
func Render(rows []Row, opts Options) (string, error) {
	return Format(Filter(rows, opts), opts)
}

// SafeFilename 取 filepath.Base 去掉目录；空名返回 "ip.csv"（legacy 语义）。
func SafeFilename(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "ip.csv"
	}
	base := filepath.Base(name)
	if strings.TrimSpace(base) == "" {
		return "ip.csv"
	}
	return base
}

// ResolveFilename 依据导出格式推导上传/导出用的纯文件名。
//
// 规则：format 仅接受 csv/txt，其他返回错误；path 为空用 "cfdata-results.<format>"；
// 扩展名不符则替换/补齐为 .<format>；最后经 SafeFilename 去掉任何目录部分。返回值
// 是**纯文件名**（不含目录），供 CLI remote 上传回退推导远端名称使用。实际写盘的
// 目标路径由 resolveExportTarget/WriteFile 解析：显式绝对路径原样保留，显式相对
// 路径与默认名相对**运行基准目录**定位，而不是相对进程当前目录。
func ResolveFilename(path, format string) (string, error) {
	format = strings.ToLower(strings.TrimSpace(format))
	if format != "csv" && format != "txt" {
		return "", fmt.Errorf("export: 不支持的导出格式: %q", format)
	}
	filename := strings.TrimSpace(path)
	if filename == "" {
		filename = "cfdata-results." + format
	}
	ext := "." + format
	if !strings.HasSuffix(strings.ToLower(filename), ext) {
		filename = strings.TrimSuffix(filename, filepath.Ext(filename)) + ext
	}
	return SafeFilename(filename), nil
}

// resolveExportTarget 解析导出目标路径与返回值展示名。
//
// 规则：format 仅接受 csv/txt；path 为空时使用默认名 cfdata-results.<format>。
// 扩展名不符则替换/补齐为 .<format>。显式绝对路径保留目录并直接使用；显式相对
// 路径（含默认名）先经 SafeFilename 去目录得到基名，再相对运行基准目录解析，防止
// 结果散落到进程 cwd。返回的展示名为基名（默认即 cfdata-results.<format>）；绝对
// 路径因后续读取需完整位置而返回绝对路径。
func resolveExportTarget(path, format string) (target string, name string, err error) {
	format = strings.ToLower(strings.TrimSpace(format))
	if format != "csv" && format != "txt" {
		return "", "", fmt.Errorf("export: 不支持的导出格式: %q", format)
	}
	raw := strings.TrimSpace(path)
	if raw == "" {
		raw = "cfdata-results." + format
	}
	ext := "." + format
	if !strings.HasSuffix(strings.ToLower(raw), ext) {
		raw = strings.TrimSuffix(raw, filepath.Ext(raw)) + ext
	}
	if filepath.IsAbs(raw) {
		target = filepath.Clean(raw)
		return target, target, nil
	}
	norm := SafeFilename(filepath.Clean(raw))
	return runtimepath.Resolve(norm), norm, nil
}

// WriteFile 将 content 以 UTF-8 BOM 前缀写入文件并返回最终文件名。
//
// 目标路径经 resolveExportTarget 解析：显式绝对路径保留，显式相对路径与默认名
// 相对运行基准目录（非 Android 为可执行文件目录，Android 为 filesDir）。返回值
// 保持相对文件名（默认 cfdata-results.<format>）以便展示/上传定位；绝对路径输入
// 返回其绝对路径。先写入同目录临时文件再 rename 原子发布，rename 前 Chmod(0644)
// 固定文件权限；写失败/rename 失败会清理临时文件。
func WriteFile(path, format, content string) (string, error) {
	filename, displayName, err := resolveExportTarget(path, format)
	if err != nil {
		return "", err
	}
	ext := filepath.Ext(filename)

	dir := filepath.Dir(filename)
	temp, err := os.CreateTemp(dir, ".cfdata-*"+ext)
	if err != nil {
		return "", err
	}
	tempName := temp.Name()
	// 任一步骤失败都清理临时文件；成功 rename 后置空以免误删已发布文件。
	defer func() {
		if tempName != "" {
			_ = os.Remove(tempName)
		}
	}()

	if err := writeContent(temp, content); err != nil {
		_ = temp.Close()
		return "", err
	}
	// 临时文件默认 0600，显式改为 0644 以贴近 legacy os.Create + umask 的常见结果。
	if err := temp.Chmod(0o644); err != nil {
		_ = temp.Close()
		return "", err
	}
	if err := temp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tempName, filename); err != nil {
		return "", err
	}
	tempName = ""
	return displayName, nil
}

// writeContent 向文件写入 UTF-8 BOM 与正文。
func writeContent(w io.Writer, content string) error {
	if _, err := io.WriteString(w, utf8BOM); err != nil {
		return err
	}
	_, err := io.WriteString(w, content)
	return err
}

// normalizeFormat 归一化格式：空视为 txt，其余转小写。
func normalizeFormat(format string) string {
	format = strings.ToLower(strings.TrimSpace(format))
	if format == "" {
		return "txt"
	}
	return format
}

// customField 是解析后的自定义字段定义。
type customField struct {
	// Key 是字段键（小写；重复标题时追加数字后缀）。
	Key string
	// Label 是中文标题。
	Label string
	// Value 是所有行统一覆盖的值。
	Value string
}

// parseCustomFields 解析自定义字段串，语义对齐 legacy parseCLICustomFields。
//
// 每项支持 "标题:内容" 或 "key=标题:内容"；标题或内容为空则跳过该项；未显式给 key
// 时用标题小写作为 key；同一 key 重复出现时追加递增数字后缀（如 title、title1）。
func parseCustomFields(spec string) []customField {
	parts := strings.Split(spec, ",")
	fields := make([]customField, 0, len(parts))
	seen := make(map[string]int, len(parts))
	for _, part := range parts {
		item := strings.TrimSpace(part)
		key := ""
		if keyValue := strings.SplitN(item, "=", 2); len(keyValue) == 2 {
			key = strings.ToLower(strings.TrimSpace(keyValue[0]))
			item = strings.TrimSpace(keyValue[1])
		}
		labelValue := strings.SplitN(item, ":", 2)
		if len(labelValue) != 2 || strings.TrimSpace(labelValue[0]) == "" || strings.TrimSpace(labelValue[1]) == "" {
			continue
		}
		label := strings.TrimSpace(labelValue[0])
		if key == "" {
			key = strings.ToLower(label)
		}
		baseKey := key
		if count := seen[baseKey]; count > 0 {
			for {
				key = fmt.Sprintf("%s%d", baseKey, count)
				if seen[key] == 0 {
					break
				}
				count++
			}
		}
		fields = append(fields, customField{Key: key, Label: label, Value: strings.TrimSpace(labelValue[1])})
		seen[baseKey]++
		if key != baseKey {
			seen[key]++
		}
	}
	return fields
}

// resolveFields 解析字段选择，语义对齐 legacy resolveCLIFields。
//
// 支持 compact（空）、ipport、all 与逗号分隔 key；显式 key 大小写不敏感，忽略无效项，
// 全无效时回退 ipport；最后追加尚未包含的自定义 key。
func resolveFields(spec, format string, rows []Row, custom []customField) []string {
	spec = strings.TrimSpace(strings.ToLower(spec))
	customByKey := make(map[string]bool, len(custom))
	for _, field := range custom {
		customByKey[field.Key] = true
	}
	appendCustom := func(fields []string) []string {
		seen := make(map[string]bool, len(fields)+len(custom))
		result := make([]string, 0, len(fields)+len(custom))
		for _, field := range fields {
			if field == "" || seen[field] {
				continue
			}
			result = append(result, field)
			seen[field] = true
		}
		for _, field := range custom {
			if !seen[field.Key] {
				result = append(result, field.Key)
			}
		}
		return result
	}

	switch spec {
	case "", "compact":
		if format == "txt" {
			return appendCustom([]string{"ipport", "dc", "loc"})
		}
		if rowsAreOfficial(rows) {
			if rowsHaveField(rows, "speed") {
				return appendCustom([]string{"ip", "port", "latency", "speed", "dc", "region", "city"})
			}
			return appendCustom([]string{"ip", "port", "latency", "dc", "region", "city"})
		}
		return appendCustom([]string{
			"ip", "port", "tls", "latency", "speed", "outboundIP", "ipType",
			"originalInput", "dc", "loc", "region", "city", "asnNumber", "asnOrg",
		})
	case "ipport":
		return appendCustom([]string{"ipport"})
	case "all":
		fields := make([]string, 0, len(allFields()))
		for _, field := range allFields() {
			if field.Key == "ipport" {
				continue
			}
			if rowsHaveField(rows, field.Key) {
				fields = append(fields, field.Key)
			}
		}
		return appendCustom(fields)
	}

	parts := strings.Split(spec, ",")
	fields := make([]string, 0, len(parts))
	valid := map[string]string{"ipport": "ipport"}
	for _, field := range allFields() {
		valid[strings.ToLower(field.Key)] = field.Key
	}
	for _, part := range parts {
		field := strings.TrimSpace(part)
		fieldLower := strings.ToLower(field)
		if field == "" {
			continue
		}
		if customByKey[fieldLower] {
			fields = append(fields, fieldLower)
		} else if key := valid[fieldLower]; key != "" {
			fields = append(fields, key)
		}
	}
	if len(fields) == 0 {
		return appendCustom([]string{"ipport"})
	}
	return appendCustom(fields)
}

// applyCustomFields 返回应用自定义字段后的行副本；不修改入参行。
func applyCustomFields(rows []Row, custom []customField) []Row {
	if len(custom) == 0 {
		return rows
	}
	out := make([]Row, len(rows))
	for i, row := range rows {
		clone := make(Row, len(row)+len(custom))
		for key, value := range row {
			clone[key] = value
		}
		for _, field := range custom {
			clone[field.Key] = field.Value
		}
		out[i] = clone
	}
	return out
}

// formatTXT 按 legacy TXT 规则渲染：ip:port#extra1<sep>extra2。
func formatTXT(rows []Row, fields []string, opts Options) string {
	separator := resolveSeparator(opts.Separator)
	var b strings.Builder
	for _, row := range rows {
		ipport := row["ipport"]
		if ip := strings.TrimSpace(row["ip"]); ip != "" {
			if opts.V6Bracket && strings.Contains(ip, ":") {
				ipport = "[" + ip + "]:" + row["port"]
			} else {
				ipport = ip + ":" + row["port"]
			}
		} else if ipport == "" {
			ipport = row["ip"] + ":" + row["port"]
		}
		extras := make([]string, 0, len(fields))
		for _, field := range fields {
			if field == "ipport" {
				continue
			}
			if value := strings.TrimSpace(row[field]); value != "" {
				extras = append(extras, value)
			}
		}
		b.WriteString(ipport)
		if len(extras) > 0 {
			b.WriteString("#")
			b.WriteString(strings.Join(extras, separator))
		}
		b.WriteString("\n")
	}
	return b.String()
}

// formatCSV 按字段顺序输出中文表头与数据行，使用标准 CSV 转义。
//
// 导出/上传生成的 CSV 会对每个单元格套用 sanitizeCSVCell 做公式注入转义；该转义
// **只作用于导出/上传内容**，后端落盘原始 CSV 与“下载后端落盘 CSV”不得套用。
func formatCSV(rows []Row, fields []string, custom []customField) (string, error) {
	var b strings.Builder
	writer := csv.NewWriter(&b)
	headers := make([]string, 0, len(fields))
	for _, field := range fields {
		headers = append(headers, sanitizeCSVCell(fieldLabel(field, custom)))
	}
	if err := writer.Write(headers); err != nil {
		return "", err
	}
	for _, row := range rows {
		values := make([]string, 0, len(fields))
		for _, field := range fields {
			values = append(values, sanitizeCSVCell(row[field]))
		}
		if err := writer.Write(values); err != nil {
			return "", err
		}
	}
	writer.Flush()
	return b.String(), writer.Error()
}

// CSVSanitizeCell 是对外暴露的公式注入转义入口，供接入层构造上传正文复用。
//
// 语义与内部 sanitizeCSVCell 完全一致：仅用于导出/上传内容，落盘原始 CSV 与原始
// 下载不得调用。
func CSVSanitizeCell(text string) string {
	return sanitizeCSVCell(text)
}

// sanitizeCSVCell 对单个 CSV 单元格做公式注入转义。
//
// 规则（与前端 web/src/lib/export.ts 保持一致）：
//   - 以 `=`、`+`、`@`、`\t`、`\r` 开头时前缀单引号 `'`；
//   - 以 `-` 开头时，若整格是单个 `-` 或合法数字（如 `-1`、`-1.5`、`-1e3`）则原样
//     保留，否则前缀 `'`；
//   - 空串不处理。
//
// 该函数仅用于导出/上传内容；落盘原始 CSV 与原始下载不得调用，避免破坏原值。
func sanitizeCSVCell(text string) string {
	if text == "" {
		return text
	}
	switch text[0] {
	case '=', '+', '@', '\t', '\r':
		return "'" + text
	case '-':
		if text == "-" || isNumericCell(text) {
			return text
		}
		return "'" + text
	default:
		return text
	}
}

// isNumericCell 判断整格文本是否为普通十进制/科学计数法数字。
//
// 有意拒绝 `Inf`/`NaN` 与十六进制浮点等非直观写法，只接受可选的负号、数字、小数
// 点与指数部分；用于 `-` 开头单元格是否属于“合法负数”的判定。
func isNumericCell(text string) bool {
	if text == "" {
		return false
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c >= '0' && c <= '9':
		case c == '.':
		case c == 'e' || c == 'E':
		case (c == '+' || c == '-') && (i == 0 || text[i-1] == 'e' || text[i-1] == 'E'):
		default:
			return false
		}
	}
	_, err := strconv.ParseFloat(text, 64)
	return err == nil
}

// fieldLabel 返回字段标题：自定义优先，其次注册表，未知 key 原样返回。
func fieldLabel(key string, custom []customField) string {
	for _, field := range custom {
		if field.Key == key {
			return field.Label
		}
	}
	for _, field := range allFields() {
		if field.Key == key {
			return field.Label
		}
	}
	return key
}

// resolveSeparator 解析 TXT 分隔符：空→"-"，空格/space→" "，\t/tab→制表符。
func resolveSeparator(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "-"
	}
	switch strings.ToLower(value) {
	case "空格", "space":
		return " "
	case "\\t", "tab":
		return "\t"
	}
	return value
}

// filterByIPType 按 IP 类型筛选，ipType 缺省时用 IP 是否含 ":" 推断。
//
// 归一化结果为空（非法取值）时不匹配任何行，与 legacy 一致。
func filterByIPType(rows []Row, filter string) []Row {
	filter = normalizeIPTypeFilter(filter)
	if filter == "all" {
		return rows
	}
	filtered := make([]Row, 0, len(rows))
	for _, row := range rows {
		if strings.EqualFold(rowIPType(row), filter) {
			filtered = append(filtered, row)
		}
	}
	return filtered
}

// rowIPType 返回行的 IP 类型：优先 ipType 字段（小写），否则按 IP 是否含 ":" 判断。
func rowIPType(row Row) string {
	if value := strings.TrimSpace(row["ipType"]); value != "" {
		return strings.ToLower(value)
	}
	if strings.Contains(row["ip"], ":") {
		return "ipv6"
	}
	return "ipv4"
}

// normalizeIPTypeFilter 归一化 IP 类型筛选值，无法识别时返回空串。
func normalizeIPTypeFilter(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "all", "全部", "全部展示":
		return "all"
	case "4", "ipv4":
		return "ipv4"
	case "6", "ipv6":
		return "ipv6"
	default:
		return ""
	}
}

// filterByQualified 按测速合格状态筛选；无法识别的筛选取值视为不过滤（legacy 语义）。
func filterByQualified(rows []Row, filter string, speedMin float64) []Row {
	filter, ok := normalizeQualifiedFilter(filter)
	if !ok || filter == "all" {
		return rows
	}
	if speedMin <= 0 {
		speedMin = defaultSpeedMin
	}
	filtered := make([]Row, 0, len(rows))
	for _, row := range rows {
		if speedStatus(row["speed"], speedMin) == filter {
			filtered = append(filtered, row)
		}
	}
	return filtered
}

// normalizeQualifiedFilter 归一化合格筛选值，第二个返回值表示取值是否被识别。
func normalizeQualifiedFilter(value string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "all":
		return "all", true
	case "qualified", "合格":
		return "qualified", true
	case "unqualified", "不合格":
		return "unqualified", true
	}
	return "", false
}

// MatchNumeric 判断单行是否同时满足延迟、丢包与网速数值条件（AND）。
//
// 延迟、网速阈值 nil 或 <=0 表示关闭；丢包阈值 nil 表示关闭、0 表示启用（仅 0%）。
// 启用时该字段缺失/无法解析视为不满足，因而会被过滤掉。该谓词供导出/上传层复用，
// 保证逐行过滤语义一致。
func MatchNumeric(row Row, opts Options) bool {
	return matchLatency(row["latency"], opts.LatencyMax) &&
		matchLoss(row["lossRate"], opts.LossMax) &&
		matchSpeed(row["speed"], opts.SpeedMin)
}

// filterByLatency 按延迟上限过滤；nil 或 <=0 表示关闭。
//
// 启用时只保留可解析且严格小于上限的行；缺失/无法解析的行会被丢弃。
func filterByLatency(rows []Row, max *int) []Row {
	if max == nil || *max <= 0 {
		return rows
	}
	filtered := make([]Row, 0, len(rows))
	for _, row := range rows {
		if matchLatency(row["latency"], max) {
			filtered = append(filtered, row)
		}
	}
	return filtered
}

// filterByLoss 按丢包率上限过滤；nil 表示关闭。
//
// 0 表示严格只保留 0% 丢包；>0 表示保留丢包率 <= 上限的行。启用时缺失/无法解析
// 的行会被丢弃。
func filterByLoss(rows []Row, max *float64) []Row {
	if max == nil || *max < 0 {
		return rows
	}
	filtered := make([]Row, 0, len(rows))
	for _, row := range rows {
		if matchLoss(row["lossRate"], max) {
			filtered = append(filtered, row)
		}
	}
	return filtered
}

// filterBySpeed 按网速下限过滤；nil 或 <=0 表示关闭。
//
// 启用时只保留可解析且严格大于下限的行；缺失/无法解析的行会被丢弃。
func filterBySpeed(rows []Row, min *float64) []Row {
	if min == nil || *min <= 0 {
		return rows
	}
	filtered := make([]Row, 0, len(rows))
	for _, row := range rows {
		if matchSpeed(row["speed"], min) {
			filtered = append(filtered, row)
		}
	}
	return filtered
}

// matchLatency 判断延迟文本是否严格小于上限；未启用或不可解析时按语义返回。
func matchLatency(text string, max *int) bool {
	if max == nil || *max <= 0 {
		return true
	}
	latency, ok := parseLatencyFilter(text)
	if !ok {
		return false
	}
	return latency < float64(*max)
}

// matchLoss 判断丢包率是否满足上限；未启用或不可解析时按语义返回。
func matchLoss(text string, max *float64) bool {
	if max == nil || *max < 0 {
		return true
	}
	loss, ok := parseLossPercent(text)
	if !ok {
		return false
	}
	if *max == 0 {
		return loss == 0
	}
	return loss <= *max
}

// matchSpeed 判断网速是否严格大于下限；未启用或不可解析时按语义返回。
func matchSpeed(text string, min *float64) bool {
	if min == nil || *min <= 0 {
		return true
	}
	speed, ok := parseSpeedMB(text)
	if !ok {
		return false
	}
	return speed > *min
}

// parseLatencyFilter 解析延迟文本（形如 "12ms"）用于数值过滤。
//
// 第二个返回值表示是否可解析：空串、非数值与 NaN/Inf 均视为不可解析，调用方据此
// 丢弃该行。与 parseLatencyMS（排序用，失败返回 MaxFloat64）分离，避免把“未知”
// 混入过滤。
func parseLatencyFilter(text string) (float64, bool) {
	text = strings.TrimSpace(text)
	if text == "" {
		return 0, false
	}
	text = strings.TrimSpace(strings.TrimSuffix(text, "ms"))
	value, err := strconv.ParseFloat(text, 64)
	if err != nil || math.IsNaN(value) || math.IsInf(value, 0) {
		return 0, false
	}
	return value, true
}

// parseLossPercent 解析丢包率文本（形如 "25%"）为百分比数值。
//
// 允许带或不带 "%" 后缀；空串、非数值与 NaN/Inf 视为不可解析。
func parseLossPercent(text string) (float64, bool) {
	text = strings.TrimSpace(text)
	if text == "" {
		return 0, false
	}
	text = strings.TrimSpace(strings.TrimSuffix(text, "%"))
	value, err := strconv.ParseFloat(text, 64)
	if err != nil || math.IsNaN(value) || math.IsInf(value, 0) {
		return 0, false
	}
	return value, true
}

// speedStatus 判定测速状态，等价 legacy getNSBSpeedStatus（本包不依赖 internal/speed）。
//
// 空/"-"/"未测速"→untested；文本含 "MB/s" 且解析值 >= minMB→qualified；否则 unqualified。
func speedStatus(text string, minMB float64) string {
	text = strings.TrimSpace(text)
	if text == "" || text == "-" || text == "未测速" {
		return "untested"
	}
	if strings.Contains(text, "MB/s") {
		value := strings.TrimSuffix(strings.TrimSpace(strings.TrimSuffix(text, "MB/s")), "MB/s")
		if speed, err := strconv.ParseFloat(value, 64); err == nil && speed >= minMB {
			return "qualified"
		}
	}
	return "unqualified"
}

// sliceRange 按 1 起、含端点的行区间切片；start<1 视为 1，end<=0/超长视为末尾。
func sliceRange(rows []Row, start, end int) []Row {
	if start < 1 {
		start = 1
	}
	if start > len(rows) {
		return nil
	}
	if end <= 0 || end > len(rows) {
		end = len(rows)
	}
	if end < start {
		return nil
	}
	return rows[start-1 : end]
}

// rowsAreOfficial 判断行集合是否为官方（非 NSB）结果：
// 任一 NSB 专属字段非空即判定为非官方；空集合视为非官方。
func rowsAreOfficial(rows []Row) bool {
	if len(rows) == 0 {
		return false
	}
	for _, row := range rows {
		if hasAnyField(row,
			"tls", "outboundIP", "ipType", "loc", "asnNumber", "asnOrg",
			"visitScheme", "tlsVersion", "sni", "httpVersion", "warp",
			"gateway", "rbi", "kex", "timestamp") {
			return false
		}
	}
	return true
}

// rowsHaveField 判断是否存在任一行的指定字段非空。
func rowsHaveField(rows []Row, field string) bool {
	for _, row := range rows {
		if strings.TrimSpace(row[field]) != "" {
			return true
		}
	}
	return false
}

// hasAnyField 判断行中任一指定字段非空。
func hasAnyField(row Row, fields ...string) bool {
	for _, field := range fields {
		if strings.TrimSpace(row[field]) != "" {
			return true
		}
	}
	return false
}
