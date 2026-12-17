package model

import "testing"

// TestLatencyMultiplier 覆盖三种已知扫描分支以及未知模式的兜底分支。
func TestLatencyMultiplier(t *testing.T) {
	tests := []struct {
		name     string
		scanMode string
		isTLS    bool
		want     float64
	}{
		{name: "tcping 忽略 TLS", scanMode: ScanModeTCPing, isTLS: true, want: 1.0},
		{name: "tcping 非 TLS", scanMode: ScanModeTCPing, isTLS: false, want: 1.0},
		{name: "httping 非 TLS", scanMode: ScanModeHTTPing, isTLS: false, want: 1.3},
		{name: "httping TLS", scanMode: ScanModeHTTPing, isTLS: true, want: 4.0},
		{name: "未知模式回退 tcping 系数", scanMode: "unknown", isTLS: true, want: 1.0},
		{name: "空模式回退 tcping 系数", scanMode: "", isTLS: false, want: 1.0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := LatencyMultiplier(tt.scanMode, tt.isTLS); got != tt.want {
				t.Fatalf("LatencyMultiplier(%q, %v) = %v, want %v", tt.scanMode, tt.isTLS, got, tt.want)
			}
		})
	}
}
