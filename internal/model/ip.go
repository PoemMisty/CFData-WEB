package model

import (
	"net"
	"strings"
)

// IPType 返回 IP 的文本地址族，供 v1 UI 展示使用。
//
// 返回值沿用 v1：IPv4、IPv6；输入去空白后为空返回“未知”；无法解析返回
// “无效IP”。与 v1 的差异是解析前会去除首尾空白，避免上游带空白时误判。
func IPType(ip string) string {
	text := strings.TrimSpace(ip)
	if text == "" {
		return "未知"
	}
	parsed := net.ParseIP(text)
	if parsed == nil {
		return "无效IP"
	}
	if parsed.To4() != nil {
		return "IPv4"
	}
	return "IPv6"
}
