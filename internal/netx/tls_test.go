package netx

import (
	"crypto/x509"
	"testing"
)

// TestTLSConfig 验证 ServerName 设置、每次返回新配置且根证书来自内嵌 CA。
func TestTLSConfig(t *testing.T) {
	cfg := TLSConfig("example.com")
	if cfg == nil {
		t.Fatal("TLSConfig 返回 nil")
	}
	if cfg.ServerName != "example.com" {
		t.Fatalf("ServerName = %q, want example.com", cfg.ServerName)
	}
	if cfg.RootCAs == nil || len(cfg.RootCAs.Subjects()) == 0 {
		t.Fatal("TLSConfig 应注入非空内嵌根证书池")
	}
	other := TLSConfig("example.com")
	if cfg == other {
		t.Fatal("TLSConfig 每次应返回新的配置对象")
	}
}

// TestTLSConfigEmbeddedCAUnavailable 验证内嵌 CA 不可用时 RootCAs 为非 nil 空池。
//
// 失败即关闭：RootCAs 必须非 nil 且为空，避免 Go 在 nil 时静默回退系统根证书。
func TestTLSConfigEmbeddedCAUnavailable(t *testing.T) {
	stubEmbeddedParser(t, func() *x509.CertPool { return nil })

	cfg := TLSConfig("example.com")
	if cfg.RootCAs == nil {
		t.Fatal("内嵌 CA 不可用时 RootCAs 应为非 nil 空池")
	}
	if n := len(cfg.RootCAs.Subjects()); n != 0 {
		t.Fatalf("内嵌 CA 不可用时 RootCAs 应为空池，实际含 %d 张证书", n)
	}
}
