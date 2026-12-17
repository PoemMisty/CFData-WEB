package export

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"

	"github.com/PoemMisty/CFData-WEB/internal/model"
)

// OfficialRows 按 legacy officialResultRows/officialScanRows 语义构建官方测速结果行并排序。
//
// 构建规则：
//   - tests 为空时完全使用 scans（字段不含 speed），latency 直接取 ScanResult.LatencyStr；
//   - tests 非空时以 tests 为主，按 IP 从 scanByIP 补 port、dc/dcCountry/region/city；
//     port 为 0 时回退到 test 的 Port；仅当 dc 为空（无匹配扫描）时回退到 test 的
//     dc/dcCountry/region/city；
//   - latency 用 AvgLatency 毫秒格式化为 "Nms"（向下取整到毫秒）；speed 取 TestResult.Speed；
//     lossRate 用 "%.0f%%"（LossRate 为 0..1 小数），供丢包率数值过滤使用。
//
// 排序规则（稳定）：有可用 speed 的行在前且按 speed 降序，其次 latency 升序，最后 IP 升序。
// scanMode 传入 model.ScanModeTCPing/model.ScanModeHTTPing，输出 "TCPing"/"HTTPing"。
func OfficialRows(scans []model.ScanResult, tests []model.TestResult, scanMode string) []Row {
	if len(tests) == 0 {
		rows := officialScanRows(scans, scanMode)
		sortOfficialRows(rows)
		return rows
	}

	scanByIP := make(map[string]model.ScanResult, len(scans))
	for _, res := range scans {
		scanByIP[res.IP] = res
	}
	modeLabel := scanModeLabel(scanMode)
	rows := make([]Row, 0, len(tests))
	for _, res := range tests {
		scan := scanByIP[res.IP]
		port := scan.Port
		if port == 0 {
			port = res.Port
		}
		// region/city 与 dc/dcCountry 同源取扫描结果，正是 legacy officialResultRows 行为。
		row := Row{
			"ip":        res.IP,
			"port":      strconv.Itoa(port),
			"ipport":    fmt.Sprintf("%s:%d", res.IP, port),
			"dc":        scan.DataCenter,
			"dcCountry": scan.DCCountry,
			"region":    scan.Region,
			"city":      scan.City,
			"latency":   fmt.Sprintf("%dms", res.AvgLatency.Milliseconds()),
			"lossRate":  fmt.Sprintf("%.0f%%", res.LossRate*100),
			"speed":     res.Speed,
			"scanMode":  modeLabel,
		}
		// 无匹配扫描结果时，整组机房/地区信息回退到测速结果自身携带的值。
		if row["dc"] == "" {
			row["dc"] = res.DataCenter
			row["dcCountry"] = res.DCCountry
			row["region"] = res.Region
			row["city"] = res.City
		}
		rows = append(rows, row)
	}
	sortOfficialRows(rows)
	return rows
}

// officialScanRows 仅依据扫描结果构建行（无 speed 字段）。
func officialScanRows(scans []model.ScanResult, scanMode string) []Row {
	modeLabel := scanModeLabel(scanMode)
	rows := make([]Row, 0, len(scans))
	for _, res := range scans {
		rows = append(rows, Row{
			"ip":        res.IP,
			"port":      strconv.Itoa(res.Port),
			"ipport":    fmt.Sprintf("%s:%d", res.IP, res.Port),
			"dc":        res.DataCenter,
			"dcCountry": res.DCCountry,
			"region":    res.Region,
			"city":      res.City,
			"latency":   res.LatencyStr,
			"scanMode":  modeLabel,
		})
	}
	return rows
}

// NSBRows 按 legacy nsbCSVRow/nsbCSVRows 语义构建非标（NSB）结果行。
//
// includeSpeed 控制 speed 列：
//   - false：speed 恒为 "-"（v1 默认 speedTest=0 时即如此）；
//   - true：优先使用 SpeedText（非空时原样输出，不做 trim）；为空时已测速输出
//     "%.2fMB/s"（DownloadSpeed 已是 MB/s），未测速输出“未测速”。
//
// 其他字段规则：
//   - tls 由 VisitScheme=="https" 推导（strconv.FormatBool）；
//   - lossRate 用 "%.0f%%"（LossRate 为 0..1 小数）；
//   - scanMode 输出 "TCPing"/"HTTPing"；
//   - asnNumber/asnOrg 为空时输出 "-"；
//   - IPTestResult 无 dcCountry 字段，故该 key 留空。
func NSBRows(results []model.IPTestResult, scanMode string, includeSpeed bool) []Row {
	rows := make([]Row, 0, len(results))
	modeLabel := scanModeLabel(scanMode)
	for _, r := range results {
		speed := "-"
		if includeSpeed {
			speed = r.SpeedText
			// 判空用 TrimSpace，但非空时原样输出（保留首尾空白），与 legacy 一致。
			if strings.TrimSpace(speed) == "" {
				if r.SpeedTested {
					speed = fmt.Sprintf("%.2fMB/s", r.DownloadSpeed)
				} else {
					speed = "未测速"
				}
			}
		}
		rows = append(rows, Row{
			"ip":            r.IP,
			"port":          strconv.Itoa(r.Port),
			"ipport":        fmt.Sprintf("%s:%d", r.IP, r.Port),
			"tls":           strconv.FormatBool(r.VisitScheme == "https"),
			"lossRate":      fmt.Sprintf("%.0f%%", r.LossRate*100),
			"latency":       r.Latency,
			"scanMode":      modeLabel,
			"speed":         speed,
			"outboundIP":    r.OutboundIP,
			"ipType":        r.IPType,
			"originalInput": r.OriginalInput,
			"dc":            r.DataCenter,
			"loc":           r.LocCode,
			"region":        r.Region,
			"city":          r.City,
			"asnNumber":     fallbackDash(r.ASNNumber),
			"asnOrg":        fallbackDash(r.ASNOrg),
			"visitScheme":   r.VisitScheme,
			"tlsVersion":    r.TLSVersion,
			"sni":           r.SNI,
			"httpVersion":   r.HTTPVersion,
			"warp":          r.Warp,
			"gateway":       r.Gateway,
			"rbi":           r.RBI,
			"kex":           r.Kex,
			"timestamp":     r.Timestamp,
		})
	}
	return rows
}

// scanModeLabel 返回扫描方式展示标签：HTTPing 或 TCPing（默认）。
func scanModeLabel(scanMode string) string {
	if scanMode == model.ScanModeHTTPing {
		return "HTTPing"
	}
	return "TCPing"
}

// fallbackDash 空值返回 "-"，非空原样返回。
func fallbackDash(value string) string {
	if strings.TrimSpace(value) == "" {
		return "-"
	}
	return value
}

// sortOfficialRows 对官方结果行做稳定排序：
// 有可用 speed 的在前且按 speed 降序，其次 latency 升序，最后 IP 升序。
func sortOfficialRows(rows []Row) {
	sort.SliceStable(rows, func(i, j int) bool {
		speedI, okI := parseSpeedMB(rows[i]["speed"])
		speedJ, okJ := parseSpeedMB(rows[j]["speed"])
		if okI != okJ {
			return okI
		}
		if okI && speedI != speedJ {
			return speedI > speedJ
		}
		latencyI := parseLatencyMS(rows[i]["latency"])
		latencyJ := parseLatencyMS(rows[j]["latency"])
		if latencyI != latencyJ {
			return latencyI < latencyJ
		}
		return rows[i]["ip"] < rows[j]["ip"]
	})
}

// parseSpeedMB 解析形如 "12.34MB/s" 的文本；必须包含 "MB/s" 且数值可解析才视为可用。
func parseSpeedMB(value string) (float64, bool) {
	value = strings.TrimSpace(value)
	if !strings.Contains(value, "MB/s") {
		return 0, false
	}
	speed, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(value, "MB/s")), 64)
	if err != nil {
		return 0, false
	}
	return speed, true
}

// parseLatencyMS 解析形如 "12ms" 的延迟文本；解析失败返回 math.MaxFloat64 以排到末尾。
func parseLatencyMS(value string) float64 {
	latency, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(value, "ms")), 64)
	if err != nil {
		return math.MaxFloat64
	}
	return latency
}
