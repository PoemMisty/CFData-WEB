package config

import (
	"fmt"
	"strings"
)

// 官方测试端口集合（v1 兼容的 13 个端口）。
//
// 这是官方端口限制的唯一来源：配置校验、CLI flag/菜单与 WS 官方入口均经
// Validate 或直接调用 IsOfficialPort 复用，避免多处硬编码漂移。HTTPS 与 HTTP
// 列表分别用于 fallback scheme 判定和前端下拉展示。切片不导出，防止包外修改。
var (
	// officialHTTPSPorts 是 v1 允许的 HTTPS 端口（443 为默认）。
	officialHTTPSPorts = []int{443, 2053, 2083, 2087, 2096, 8443}
	// officialHTTPPorts 是 v1 允许的 HTTP 端口。
	officialHTTPPorts = []int{80, 8080, 8880, 2052, 2082, 2086, 2095}
)

// OfficialHTTPSPorts 返回允许的官方 HTTPS 端口副本（按展示顺序，含默认 443）。
//
// 返回新切片，调用方可修改而不影响包内状态；本函数无锁且不读写全局可变状态，
// 可并发调用。
func OfficialHTTPSPorts() []int {
	ports := make([]int, len(officialHTTPSPorts))
	copy(ports, officialHTTPSPorts)
	return ports
}

// OfficialHTTPPorts 返回允许的官方 HTTP 端口副本（按展示顺序）。
//
// 返回新切片，调用方可修改而不影响包内状态；可并发调用。
func OfficialHTTPPorts() []int {
	ports := make([]int, len(officialHTTPPorts))
	copy(ports, officialHTTPPorts)
	return ports
}

// OfficialPorts 返回全部允许的官方端口副本（HTTPS 在前、HTTP 在后）。
//
// 返回新切片，调用方可修改而不影响包内状态；可并发调用。
func OfficialPorts() []int {
	ports := make([]int, 0, len(officialHTTPSPorts)+len(officialHTTPPorts))
	ports = append(ports, officialHTTPSPorts...)
	ports = append(ports, officialHTTPPorts...)
	return ports
}

// IsOfficialPort 判断 port 是否属于 v1 允许的 13 个官方测试端口。
//
// 仅用于官方配置/选择/扫描/详情测试入口；历史结果表格中的其他端口可照常作为
// 测速目标，不得用本函数过滤测速目标。可并发调用。
func IsOfficialPort(port int) bool {
	for _, p := range officialHTTPSPorts {
		if p == port {
			return true
		}
	}
	for _, p := range officialHTTPPorts {
		if p == port {
			return true
		}
	}
	return false
}

// OfficialPortIsHTTPS 判断官方端口是否走 HTTPS（否即 HTTP）。
//
// 仅供内部/展示辅助；未知端口返回 false。可并发调用。
func OfficialPortIsHTTPS(port int) bool {
	for _, p := range officialHTTPSPorts {
		if p == port {
			return true
		}
	}
	return false
}

// OfficialPortsText 返回用于校验/帮助提示的端口列表文本，以中文顿号分隔。
//
// 例：443、2053、…、2095。可并发调用。
func OfficialPortsText() string {
	ports := OfficialPorts()
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = fmt.Sprintf("%d", p)
	}
	return strings.Join(parts, "、")
}
