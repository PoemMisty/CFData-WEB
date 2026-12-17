package model

import (
	"fmt"
	"strconv"
)

// ToNSBMessage 把完整的 IP 测试结果转换为非标扫描消息。
//
// 转换规则与 v1 的 toNSBMessage 保持一致：
//   - 端口与 TLS 以字符串下发，TLS 由 VisitScheme == "https" 推导；
//   - LossRate 是 0 到 1 的小数，格式化为保留 0 位小数的百分比文本；
//   - 速度取 SpeedText，避免调用方重复格式化。
//
// 接收者是指针以避免复制大结构；r 为 nil 时返回零值消息。
func (r *IPTestResult) ToNSBMessage() NSBScanMessage {
	if r == nil {
		return NSBScanMessage{}
	}
	return NSBScanMessage{
		IP:             r.IP,
		OriginalInput:  r.OriginalInput,
		Port:           strconv.Itoa(r.Port),
		TLS:            strconv.FormatBool(r.VisitScheme == "https"),
		DC:             r.DataCenter,
		Loc:            r.LocCode,
		Region:         r.Region,
		City:           r.City,
		Latency:        r.Latency,
		LossRate:       formatLossRate(r.LossRate),
		Speed:          r.SpeedText,
		SpeedQualified: r.SpeedQualified,
		OutboundIP:     r.OutboundIP,
		IPType:         r.IPType,
		ASNNumber:      r.ASNNumber,
		ASNOrg:         r.ASNOrg,
		VisitScheme:    r.VisitScheme,
		TLSVersion:     r.TLSVersion,
		SNI:            r.SNI,
		HTTPVersion:    r.HTTPVersion,
		Warp:           r.Warp,
		Gateway:        r.Gateway,
		RBI:            r.RBI,
		Kex:            r.Kex,
		Timestamp:      r.Timestamp,
	}
}

// ToCompactNSBMessage 把 IP 测试结果转换为精简版非标扫描消息。
//
// 与 ToNSBMessage 相比只保留核心字段（地址、端口、位置、延迟、速度、
// 出站 IP、IP 类型与 ASN），用于紧凑模式下的实时下发，降低消息体积。
// 接收者是指针；r 为 nil 时返回零值消息。
func (r *IPTestResult) ToCompactNSBMessage() NSBScanMessage {
	if r == nil {
		return NSBScanMessage{}
	}
	return NSBScanMessage{
		IP:             r.IP,
		OriginalInput:  r.OriginalInput,
		Port:           strconv.Itoa(r.Port),
		TLS:            strconv.FormatBool(r.VisitScheme == "https"),
		DC:             r.DataCenter,
		Loc:            r.LocCode,
		Region:         r.Region,
		City:           r.City,
		Latency:        r.Latency,
		LossRate:       formatLossRate(r.LossRate),
		Speed:          r.SpeedText,
		SpeedQualified: r.SpeedQualified,
		OutboundIP:     r.OutboundIP,
		IPType:         r.IPType,
		ASNNumber:      r.ASNNumber,
		ASNOrg:         r.ASNOrg,
	}
}

// formatLossRate 把 0 到 1 的丢包率格式化为百分比文本。
// 采用 %.0f 与 v1 行为一致，例如 0.25 -> "25%"。
func formatLossRate(rate float64) string {
	return fmt.Sprintf("%.0f%%", rate*100)
}
