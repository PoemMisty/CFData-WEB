package config

import (
	"strings"
	"testing"
)

// TestOfficialPortsSingleSource 验证 13 个官方端口集合、顺序、副本隔离与判定。
func TestOfficialPortsSingleSource(t *testing.T) {
	wantHTTPS := []int{443, 2053, 2083, 2087, 2096, 8443}
	wantHTTP := []int{80, 8080, 8880, 2052, 2082, 2086, 2095}
	https := OfficialHTTPSPorts()
	httpPorts := OfficialHTTPPorts()
	all := OfficialPorts()
	if len(all) != 13 {
		t.Fatalf("官方端口数 = %d，期望 13", len(all))
	}
	for i, p := range wantHTTPS {
		if https[i] != p {
			t.Fatalf("HTTPS 端口[%d] = %d，期望 %d", i, https[i], p)
		}
	}
	for i, p := range wantHTTP {
		if httpPorts[i] != p {
			t.Fatalf("HTTP 端口[%d] = %d，期望 %d", i, httpPorts[i], p)
		}
	}
	for _, p := range all {
		if !IsOfficialPort(p) {
			t.Fatalf("端口 %d 应属于官方集合", p)
		}
	}
	for _, p := range []int{0, 1, 81, 444, 8444, 65535, -1} {
		if IsOfficialPort(p) {
			t.Fatalf("端口 %d 不应属于官方集合", p)
		}
	}
	if !OfficialPortIsHTTPS(443) || OfficialPortIsHTTPS(80) {
		t.Fatal("OfficialPortIsHTTPS 判定异常")
	}
	if text := OfficialPortsText(); text == "" ||
		!strings.Contains(text, "443") || !strings.Contains(text, "2095") {
		t.Fatalf("OfficialPortsText = %q", text)
	}
	// 返回副本：修改不影响后续调用。
	all[0] = 9999
	https[0] = 9999
	httpPorts[0] = 9999
	if OfficialPorts()[0] != 443 || OfficialHTTPSPorts()[0] != 443 || OfficialHTTPPorts()[0] != 80 {
		t.Fatal("修改返回切片不应影响包内端口集合")
	}
}

// TestValidateOfficialPortAllowsAll13 验证 13 个官方端口全部通过 Validate。
func TestValidateOfficialPortAllowsAll13(t *testing.T) {
	for _, port := range OfficialPorts() {
		cfg := Default()
		cfg.Official.Port = port
		if err := Validate(cfg); err != nil {
			t.Fatalf("端口 %d 应合法，实际错误: %v", port, err)
		}
	}
	cfg := Default()
	cfg.Official.Port = 8444
	err := Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "official.port 仅支持") {
		t.Fatalf("非官方端口应返回明确错误，实际: %v", err)
	}
}
