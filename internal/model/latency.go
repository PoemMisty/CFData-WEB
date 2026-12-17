package model

// LatencyMultiplier 返回指定扫描模式下的延迟折算系数。
//
// 设计意图：不同扫描口径得到的延迟不可直接比较，需要乘以固定系数把
// httping 结果折算到与 tcping 同一量纲后再排序或筛选：
//   - tcping（以及任何未知模式）只测 TCP 握手，系数为 1.0；
//   - httping 非 TLS 需要额外完成 HTTP 请求，系数为 1.3；
//   - httping TLS 还要完成 TLS 握手，系数为 4.0。
//
// 参数 scanMode 为扫描方式字符串；isTLS 仅在 httping 模式下生效。
// 返回值始终为正数，调用方可直接用于延迟比较。
func LatencyMultiplier(scanMode string, isTLS bool) float64 {
	if scanMode != ScanModeHTTPing {
		return 1.0
	}
	if isTLS {
		return 4.0
	}
	return 1.3
}
