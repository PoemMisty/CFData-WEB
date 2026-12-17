package model

import "testing"

// TestIPTestResultToNSBMessage 验证完整消息的端口、TLS、丢包率与速度映射。
func TestIPTestResultToNSBMessage(t *testing.T) {
	r := &IPTestResult{
		IP:             "1.1.1.1",
		OriginalInput:  "1.1.1.1:443",
		Port:           443,
		DataCenter:     "HKG",
		LocCode:        "HK",
		Region:         "Hong Kong",
		City:           "Hong Kong",
		Latency:        "12ms",
		LossRate:       0.25,
		OutboundIP:     "2.2.2.2",
		IPType:         "IPv4",
		ASNNumber:      "AS13335",
		ASNOrg:         "Cloudflare",
		VisitScheme:    "https",
		TLSVersion:     "TLSv1.3",
		SNI:            "example.com",
		HTTPVersion:    "HTTP/2",
		Warp:           "off",
		Gateway:        "off",
		RBI:            "off",
		Kex:            "X25519",
		Timestamp:      "2026-01-01T00:00:00Z",
		DownloadSpeed:  12.5,
		SpeedText:      "12.50MB/s",
		SpeedTested:    true,
		SpeedQualified: true,
	}

	got := r.ToNSBMessage()
	if got.Port != "443" {
		t.Fatalf("Port = %q, want 443", got.Port)
	}
	if got.TLS != "true" {
		t.Fatalf("TLS = %q, want true", got.TLS)
	}
	if got.LossRate != "25%" {
		t.Fatalf("LossRate = %q, want 25%%", got.LossRate)
	}
	if got.Speed != "12.50MB/s" {
		t.Fatalf("Speed = %q, want 12.50MB/s", got.Speed)
	}
	if got.Loc != "HK" || got.DC != "HKG" {
		t.Fatalf("Loc/DC = %q/%q, want HK/HKG", got.Loc, got.DC)
	}
	if !got.SpeedQualified {
		t.Fatal("SpeedQualified = false, want true")
	}
}

// TestIPTestResultToCompactNSBMessage 验证精简消息只保留核心字段。
func TestIPTestResultToCompactNSBMessage(t *testing.T) {
	r := &IPTestResult{
		IP:          "1.1.1.1",
		Port:        80,
		VisitScheme: "http",
		LossRate:    0,
		SpeedText:   "1MB/s",
		TLSVersion:  "TLSv1.2",
	}
	got := r.ToCompactNSBMessage()
	if got.TLS != "false" {
		t.Fatalf("TLS = %q, want false", got.TLS)
	}
	if got.LossRate != "0%" {
		t.Fatalf("LossRate = %q, want 0%%", got.LossRate)
	}
	if got.TLSVersion != "" || got.SNI != "" || got.Timestamp != "" {
		t.Fatalf("精简消息不应包含扩展字段，实际 TLSVersion=%q SNI=%q Timestamp=%q", got.TLSVersion, got.SNI, got.Timestamp)
	}
}

// TestNilIPTestResultToNSBMessage 验证 nil 接收者不会 panic。
func TestNilIPTestResultToNSBMessage(t *testing.T) {
	var r *IPTestResult
	if got := r.ToNSBMessage(); (got != NSBScanMessage{}) {
		t.Fatalf("nil 接收者应返回零值消息，实际 %+v", got)
	}
	if got := r.ToCompactNSBMessage(); (got != NSBScanMessage{}) {
		t.Fatalf("nil 接收者应返回零值精简消息，实际 %+v", got)
	}
}
